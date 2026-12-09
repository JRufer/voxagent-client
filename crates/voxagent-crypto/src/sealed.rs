//! Sealed transport framing.
//!
//! Each message in a direction has a counter `n`.
//!
//! - Nonce (24 bytes): `direction (1) | 15 zero bytes | n (u64 BE)`.
//! - AAD: `"voxagent/v1/sealed" | direction (1) | len(sid) (u16 BE) | sid | n (u64 BE)`.
//! - AEAD: XChaCha20-Poly1305 with the direction's session key.
//! - Wire: [`SealedFrame`] `{ "sid", "n", "ct": base64 }`; an SSE frame's `data` is
//!   `{ "n", "ct" }`.
//!
//! The receiver accepts each counter once, within a window of [`WINDOW`] below the highest
//! counter seen, so concurrent requests and streams may arrive out of order.

use crate::{CryptoError, Result};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead, aead::Payload};
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::Zeroizing;

/// Replay window size.
pub const WINDOW: u64 = 1024;

/// Direction of a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Direction {
    /// Client to server.
    ClientToServer = 1,
    /// Server to client.
    ServerToClient = 2,
}

/// The nonce for counter `n`.
pub fn nonce(dir: Direction, n: u64) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0] = dir as u8;
    out[16..].copy_from_slice(&n.to_be_bytes());
    out
}

/// The AAD for counter `n`.
pub fn aad(dir: Direction, sid: &str, n: u64) -> Vec<u8> {
    let s = sid.as_bytes();
    let mut a = Vec::with_capacity(18 + 1 + 2 + s.len() + 8);
    a.extend_from_slice(b"voxagent/v1/sealed");
    a.push(dir as u8);
    a.extend_from_slice(&u16::try_from(s.len()).unwrap_or(u16::MAX).to_be_bytes());
    a.extend_from_slice(s);
    a.extend_from_slice(&n.to_be_bytes());
    a
}

/// Seal one frame.
pub fn seal(
    key: &[u8; 32],
    dir: Direction,
    sid: &str,
    n: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    XChaCha20Poly1305::new(&(*key).into())
        .encrypt(
            &XNonce::from(nonce(dir, n)),
            Payload {
                msg: plaintext,
                aad: &aad(dir, sid, n),
            },
        )
        .map_err(|_| CryptoError::Seal)
}

/// Open one frame (no replay check; see [`Opener`]).
pub fn open(
    key: &[u8; 32],
    dir: Direction,
    sid: &str,
    n: u64,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    XChaCha20Poly1305::new(&(*key).into())
        .decrypt(
            &XNonce::from(nonce(dir, n)),
            Payload {
                msg: ciphertext,
                aad: &aad(dir, sid, n),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Open)
}

/// A sealed request or response body.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealedFrame {
    /// Session id.
    pub sid: String,
    /// Counter.
    pub n: u64,
    /// Ciphertext, base64.
    pub ct: String,
}

/// An SSE frame's `data`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SealedEvent {
    /// Counter.
    pub n: u64,
    /// Ciphertext, base64.
    pub ct: String,
}

/// The request inside a sealed frame: any `/v1/*` route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InnerRequest {
    /// HTTP method.
    pub method: String,
    /// Path and query, starting with `/v1/`.
    pub path: String,
    /// Selected headers (for example `Idempotency-Key`, `Last-Event-ID`).
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Body (UTF-8, usually JSON); empty for none.
    #[serde(default)]
    pub body: String,
}

/// The response inside a sealed frame. For an event stream, `body` is empty and the events
/// follow as [`SealedEvent`] frames.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct InnerResponse {
    /// HTTP status.
    pub status: u16,
    /// Selected headers (for example `Content-Type`, `Retry-After`).
    #[serde(default)]
    pub headers: Vec<(String, String)>,
    /// Body.
    #[serde(default)]
    pub body: String,
}

/// One server-sent event, the plaintext of a [`SealedEvent`].
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq, Eq)]
pub struct PlainEvent {
    /// `id:` field (send it back as `Last-Event-ID` to resume).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `event:` field (the event type).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    /// `data:` lines joined with `\n`.
    pub data: String,
}

/// Plaintext of the sealed reply to `POST /v2/session/{sid}/open` (counter 0, server to
/// client); proves the enclave derived the same keys.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// `open`.
    pub status: String,
    /// The account the access token named.
    pub user_id: String,
    /// Idle timeout, seconds.
    pub idle_timeout_s: u64,
    /// Maximum session age, seconds.
    pub max_age_s: u64,
}

/// Seals frames in one direction with increasing counters.
pub struct Sealer {
    key: Zeroizing<[u8; 32]>,
    dir: Direction,
    sid: String,
    next: AtomicU64,
}

impl std::fmt::Debug for Sealer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Sealer({:?})", self.dir)
    }
}

impl Sealer {
    /// New sealer; counters start at 0.
    pub fn new(key: Zeroizing<[u8; 32]>, dir: Direction, sid: impl Into<String>) -> Self {
        Self {
            key,
            dir,
            sid: sid.into(),
            next: AtomicU64::new(0),
        }
    }

    /// Seal into `(n, base64 ciphertext)`.
    pub fn seal(&self, plaintext: &[u8]) -> Result<(u64, String)> {
        let n = self.next.fetch_add(1, Ordering::Relaxed);
        let ct = seal(&self.key, self.dir, &self.sid, n, plaintext)?;
        Ok((n, B64.encode(ct)))
    }

    /// Seal into a [`SealedFrame`].
    pub fn frame(&self, plaintext: &[u8]) -> Result<SealedFrame> {
        let (n, ct) = self.seal(plaintext)?;
        Ok(SealedFrame {
            sid: self.sid.clone(),
            n,
            ct,
        })
    }
}

/// A sliding replay window.
#[derive(Debug, Default, Clone)]
pub struct ReplayWindow {
    top: Option<u64>,
    seen: Vec<u64>, // bitmap of WINDOW bits below and including top
}

impl ReplayWindow {
    fn bit(&self, off: u64) -> bool {
        let (w, b) = ((off / 64) as usize, off % 64);
        self.seen.get(w).is_some_and(|x| x & (1 << b) != 0)
    }

    fn set(&mut self, off: u64) {
        let (w, b) = ((off / 64) as usize, off % 64);
        if self.seen.len() <= w {
            self.seen.resize(w + 1, 0);
        }
        self.seen[w] |= 1 << b;
    }

    /// Whether `n` would be accepted.
    pub fn check(&self, n: u64) -> bool {
        match self.top {
            None => true,
            Some(t) if n > t => true,
            Some(t) => t - n < WINDOW && !self.bit(t - n),
        }
    }

    /// Record `n` (call only after the frame authenticated).
    pub fn accept(&mut self, n: u64) -> Result<()> {
        if !self.check(n) {
            return Err(CryptoError::Replay);
        }
        match self.top {
            Some(t) if n <= t => self.set(t - n),
            Some(t) => {
                // Shift the bitmap by (n - t).
                let shift = n - t;
                let old = std::mem::take(&mut self.seen);
                self.top = Some(n);
                for w in 0..old.len() as u64 {
                    for b in 0..64 {
                        if old[w as usize] & (1 << b) != 0 {
                            let off = w * 64 + b + shift;
                            if off < WINDOW {
                                self.set(off);
                            }
                        }
                    }
                }
                self.set(0);
            }
            None => {
                self.top = Some(n);
                self.set(0);
            }
        }
        Ok(())
    }
}

/// Opens frames in one direction, each counter at most once.
pub struct Opener {
    key: Zeroizing<[u8; 32]>,
    dir: Direction,
    sid: String,
    window: Mutex<ReplayWindow>,
}

impl std::fmt::Debug for Opener {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Opener({:?})", self.dir)
    }
}

impl Opener {
    /// New opener.
    pub fn new(key: Zeroizing<[u8; 32]>, dir: Direction, sid: impl Into<String>) -> Self {
        Self {
            key,
            dir,
            sid: sid.into(),
            window: Mutex::new(ReplayWindow::default()),
        }
    }

    /// Open `(n, base64 ciphertext)`.
    pub fn open(&self, n: u64, ct_b64: &str) -> Result<Zeroizing<Vec<u8>>> {
        let ct = B64.decode(ct_b64).map_err(|_| CryptoError::Open)?;
        {
            let w = self.window.lock().map_err(|_| CryptoError::Open)?;
            if !w.check(n) {
                return Err(CryptoError::Replay);
            }
        }
        let pt = open(&self.key, self.dir, &self.sid, n, &ct)?;
        self.window
            .lock()
            .map_err(|_| CryptoError::Open)?
            .accept(n)?;
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealer_opener_and_replay() {
        let k = Zeroizing::new([4u8; 32]);
        let s = Sealer::new(k.clone(), Direction::ClientToServer, "sid");
        let o = Opener::new(k.clone(), Direction::ClientToServer, "sid");
        let a = s.frame(b"a").unwrap();
        let b = s.frame(b"b").unwrap();
        // Out of order is fine, replay is not.
        assert_eq!(&*o.open(b.n, &b.ct).unwrap(), b"b");
        assert_eq!(&*o.open(a.n, &a.ct).unwrap(), b"a");
        assert_eq!(o.open(a.n, &a.ct), Err(CryptoError::Replay));
        // Wrong direction or session fails.
        let o2 = Opener::new(k.clone(), Direction::ServerToClient, "sid");
        assert_eq!(o2.open(a.n, &a.ct), Err(CryptoError::Open));
        let o3 = Opener::new(k, Direction::ClientToServer, "other");
        assert_eq!(o3.open(a.n, &a.ct), Err(CryptoError::Open));
    }

    #[test]
    fn window_slides() {
        let mut w = ReplayWindow::default();
        w.accept(5).unwrap();
        w.accept(3).unwrap();
        assert!(w.accept(3).is_err());
        w.accept(5 + WINDOW).unwrap();
        assert!(!w.check(5), "fell out of the window");
        assert!(!w.check(5 + WINDOW));
        assert!(w.check(6 + WINDOW));
        assert!(w.check(10));
    }
}
