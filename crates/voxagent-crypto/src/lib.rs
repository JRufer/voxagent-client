//! voxagent cryptography, shared by the service and its clients.
//!
//! - [`content`]: content-column encryption (`XChaCha20-Poly1305` with per-table subkeys of
//!   the user's DEK).
//! - [`wrap`]: wrapping the DEK to a device or recovery key with HPKE (RFC 9180) using the
//!   X-Wing hybrid KEM (ML-KEM-768 + X25519).
//! - [`session`]: the session handshake (report data binding, sealed key release, session
//!   keys).
//! - [`sealed`]: framing for `/v2/sealed` requests, responses and SSE frames, with replay
//!   protection.
//!
//! Every format here is pinned by the test vectors in `vectors/v1.json`; the Kotlin client
//! must pass the same vectors.

pub mod content;
pub mod devices;
pub mod sealed;
pub mod session;
pub mod wrap;

mod rng;
pub mod vectors;

pub use rng::SeededRng;

/// Errors. They never carry key material or plaintext.
#[derive(Debug, thiserror::Error, PartialEq, Eq, Clone, Copy)]
pub enum CryptoError {
    /// Authentication failed or the input is malformed.
    #[error("decryption failed")]
    Open,
    /// Encryption failed (input too large).
    #[error("encryption failed")]
    Seal,
    /// A key has the wrong length or encoding.
    #[error("invalid key")]
    Key,
    /// The key version in a ciphertext is not available.
    #[error("unknown key version")]
    UnknownKeyVersion,
    /// A sealed frame counter was already used or is too old.
    #[error("replayed or stale frame")]
    Replay,
    /// The random number generator failed.
    #[error("random number generator failed")]
    Rng,
}

/// Result alias.
pub type Result<T> = std::result::Result<T, CryptoError>;

/// Fill `buf` from the OS RNG.
pub fn random_bytes(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| CryptoError::Rng)
}

/// A 256-bit data encryption key.
pub type Dek = zeroize::Zeroizing<[u8; 32]>;

/// A fresh random DEK.
pub fn new_dek() -> Result<Dek> {
    let mut k = zeroize::Zeroizing::new([0u8; 32]);
    random_bytes(&mut *k)?;
    Ok(k)
}
