//! Content-column encryption.
//!
//! Format: `0x01 | key_version (u16 BE) | nonce (24) | XChaCha20-Poly1305 ciphertext + tag`.
//!
//! - Subkey per table: `HKDF-SHA256(salt = none, ikm = DEK, info = "voxagent/v1/<table>")`.
//! - AAD: `"voxagent/v1/aad" | user_id (16) | len(table) (u8) | table | row_id (16) |
//!   key_version (u16 BE)`. The key version is taken from the header, so it is authenticated
//!   too, and a row cannot be moved to another user, table or row.

use crate::{CryptoError, Dek, Result};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce, aead::Aead, aead::Payload};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::BTreeMap;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Format marker of an encrypted value.
pub const FORMAT_V1: u8 = 0x01;
/// Header length (marker + key version).
pub const HEADER_LEN: usize = 3;
/// Nonce length.
pub const NONCE_LEN: usize = 24;
/// Tag length.
pub const TAG_LEN: usize = 16;

/// The per-table subkey of a DEK.
pub fn subkey(dek: &[u8; 32], table: &str) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, dek);
    let mut out = Zeroizing::new([0u8; 32]);
    let info = format!("voxagent/v1/{table}");
    // 32 bytes is always a valid HKDF-SHA256 output length.
    if hk.expand(info.as_bytes(), &mut *out).is_err() {
        unreachable!("32-byte HKDF output");
    }
    out
}

/// The AAD bytes for a row.
pub fn aad_bytes(user: Uuid, table: &str, row: Uuid, key_version: u16) -> Vec<u8> {
    let t = table.as_bytes();
    let mut a = Vec::with_capacity(15 + 16 + 1 + t.len() + 16 + 2);
    a.extend_from_slice(b"voxagent/v1/aad");
    a.extend_from_slice(user.as_bytes());
    a.push(u8::try_from(t.len()).unwrap_or(u8::MAX));
    a.extend_from_slice(t);
    a.extend_from_slice(row.as_bytes());
    a.extend_from_slice(&key_version.to_be_bytes());
    a
}

/// Encrypt with an explicit nonce (test vectors; production uses [`Keyring::seal`]).
pub fn seal_with_nonce(
    dek: &[u8; 32],
    key_version: u16,
    user: Uuid,
    table: &str,
    row: Uuid,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let key = subkey(dek, table);
    let aead = XChaCha20Poly1305::new(&(*key).into());
    let aad = aad_bytes(user, table, row, key_version);
    let ct = aead
        .encrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Seal)?;
    let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + ct.len());
    out.push(FORMAT_V1);
    out.extend_from_slice(&key_version.to_be_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// The key version of an encrypted value, if it has the v1 format.
pub fn key_version_of(ciphertext: &[u8]) -> Option<u16> {
    match ciphertext {
        [FORMAT_V1, a, b, ..] if ciphertext.len() >= HEADER_LEN + NONCE_LEN + TAG_LEN => {
            Some(u16::from_be_bytes([*a, *b]))
        }
        _ => None,
    }
}

/// Decrypt one value with the DEK of its key version.
pub fn open(
    dek: &[u8; 32],
    user: Uuid,
    table: &str,
    row: Uuid,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let kv = key_version_of(ciphertext).ok_or(CryptoError::Open)?;
    let (nonce, ct) = ciphertext[HEADER_LEN..].split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::Open)?;
    let key = subkey(dek, table);
    let aead = XChaCha20Poly1305::new(&(*key).into());
    let aad = aad_bytes(user, table, row, kv);
    aead.decrypt(&XNonce::from(nonce), Payload { msg: ct, aad: &aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Open)
}

/// A user's DEKs by key version. New values use the current version; old rows stay readable
/// until they are re-encrypted.
#[derive(Clone)]
pub struct Keyring {
    keys: BTreeMap<u16, Dek>,
    current: u16,
}

impl std::fmt::Debug for Keyring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Keyring")
            .field("versions", &self.keys.keys().collect::<Vec<_>>())
            .field("current", &self.current)
            .finish()
    }
}

impl Keyring {
    /// A keyring holding one DEK.
    pub fn new(key_version: u16, dek: Dek) -> Self {
        let mut keys = BTreeMap::new();
        keys.insert(key_version, dek);
        Self {
            keys,
            current: key_version,
        }
    }

    /// Add an older or newer key; the highest version becomes current.
    pub fn insert(&mut self, key_version: u16, dek: Dek) {
        self.keys.insert(key_version, dek);
        self.current = self.current.max(key_version);
    }

    /// The version new values are written with.
    pub fn current(&self) -> u16 {
        self.current
    }

    /// Encrypt a value with the current key and a random nonce.
    pub fn seal(&self, user: Uuid, table: &str, row: Uuid, plaintext: &[u8]) -> Result<Vec<u8>> {
        let dek = self.keys.get(&self.current).ok_or(CryptoError::Key)?;
        let mut nonce = [0u8; NONCE_LEN];
        crate::random_bytes(&mut nonce)?;
        seal_with_nonce(dek, self.current, user, table, row, &nonce, plaintext)
    }

    /// Decrypt a value with the key named in its header.
    pub fn open(
        &self,
        user: Uuid,
        table: &str,
        row: Uuid,
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>> {
        let kv = key_version_of(ciphertext).ok_or(CryptoError::Open)?;
        let dek = self.keys.get(&kv).ok_or(CryptoError::UnknownKeyVersion)?;
        open(dek, user, table, row, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> (Uuid, Uuid) {
        (Uuid::from_u128(1), Uuid::from_u128(2))
    }

    #[test]
    fn round_trip_and_binding() {
        let (u, r) = ids();
        let ring = Keyring::new(1, Zeroizing::new([7; 32]));
        let ct = ring.seal(u, "messages", r, b"hello").unwrap();
        assert_eq!(ct[0], FORMAT_V1);
        assert_eq!(&*ring.open(u, "messages", r, &ct).unwrap(), b"hello");
        // Swapping user, table or row fails.
        assert!(ring.open(Uuid::from_u128(9), "messages", r, &ct).is_err());
        assert!(ring.open(u, "memories", r, &ct).is_err());
        assert!(ring.open(u, "messages", Uuid::from_u128(9), &ct).is_err());
        // Changing the key version in the header fails (it is in the AAD).
        let mut bad = ct.clone();
        bad[2] = 2;
        let mut ring2 = Keyring::new(1, Zeroizing::new([7; 32]));
        ring2.insert(2, Zeroizing::new([7; 32]));
        assert!(ring2.open(u, "messages", r, &bad).is_err());
        // Dev plaintext rows fail closed.
        assert_eq!(
            ring.open(u, "messages", r, b"\x00hello"),
            Err(CryptoError::Open)
        );
    }

    #[test]
    fn rotation_reads_old_rows() {
        let (u, r) = ids();
        let mut ring = Keyring::new(1, Zeroizing::new([1; 32]));
        let old = ring.seal(u, "tasks", r, b"old").unwrap();
        ring.insert(2, Zeroizing::new([2; 32]));
        let new = ring.seal(u, "tasks", r, b"new").unwrap();
        assert_eq!(key_version_of(&old), Some(1));
        assert_eq!(key_version_of(&new), Some(2));
        assert_eq!(&*ring.open(u, "tasks", r, &old).unwrap(), b"old");
        assert_eq!(&*ring.open(u, "tasks", r, &new).unwrap(), b"new");
        let only_new = Keyring::new(2, Zeroizing::new([2; 32]));
        assert_eq!(
            only_new.open(u, "tasks", r, &old),
            Err(CryptoError::UnknownKeyVersion)
        );
    }
}
