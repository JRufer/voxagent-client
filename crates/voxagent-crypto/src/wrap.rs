//! DEK wrapping.
//!
//! HPKE (RFC 9180) base mode with KEM X-Wing (ML-KEM-768 + X25519, KEM id `0x647a`,
//! rejecting a non-contributory X25519 share), KDF HKDF-SHA256 and AEAD ChaCha20-Poly1305.
//!
//! - `info = "voxagent/v1/wrap" | user_id (16) | key_version (u16 BE) | holder (UTF-8)`
//! - AAD empty, plaintext = the 32-byte DEK.
//! - Stored value (`wrapped_keys.wrapped`): `enc (1120) | ciphertext (48)`, with
//!   `alg =` [`ALG`].
//!
//! A recovery key is a 32-byte secret; its X-Wing key pair is `DeriveKeyPair(recovery_key)`.

use crate::{CryptoError, Dek, Result};
use hpke::{
    Deserializable, Kem as _, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::XWingRejectNonContrib, rand_core::CryptoRng,
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// The KEM.
pub type Kem = XWingRejectNonContrib;
/// Algorithm id stored next to a wrapped key.
pub const ALG: &str = "hpke-xwing-hkdfsha256-chacha20poly1305";
/// Encapsulated key length.
pub const ENC_LEN: usize = 1120;
/// Public key length.
pub const PUBLIC_KEY_LEN: usize = 1216;
/// Wrapped DEK length.
pub const WRAPPED_LEN: usize = ENC_LEN + 32 + 16;

/// A device or enclave private key (X-Wing).
pub type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
/// A public key (X-Wing).
pub type PublicKey = <Kem as hpke::Kem>::PublicKey;

/// The `info` string for wrapping.
pub fn wrap_info(user: Uuid, key_version: u16, holder: &str) -> Vec<u8> {
    let mut i = Vec::with_capacity(16 + 16 + 2 + holder.len());
    i.extend_from_slice(b"voxagent/v1/wrap");
    i.extend_from_slice(user.as_bytes());
    i.extend_from_slice(&key_version.to_be_bytes());
    i.extend_from_slice(holder.as_bytes());
    i
}

/// Parse a public key.
pub fn public_key(bytes: &[u8]) -> Result<PublicKey> {
    PublicKey::from_bytes(bytes).map_err(|_| CryptoError::Key)
}

/// Serialize a public key.
pub fn public_key_bytes(pk: &PublicKey) -> Vec<u8> {
    pk.to_bytes().to_vec()
}

/// Derive a key pair from 32+ bytes of secret input (recovery keys, test vectors).
pub fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
    Kem::derive_keypair(ikm)
}

/// A new random key pair.
pub fn generate_keypair() -> Result<(PrivateKey, PublicKey)> {
    let mut seed = Zeroizing::new([0u8; 32]);
    crate::random_bytes(&mut *seed)?;
    Ok(derive_keypair(&*seed))
}

/// Wrap a DEK with the given RNG (test vectors pass a [`crate::SeededRng`]).
pub fn wrap_with_rng(
    recipient: &PublicKey,
    user: Uuid,
    key_version: u16,
    holder: &str,
    dek: &[u8; 32],
    rng: &mut impl CryptoRng,
) -> Result<Vec<u8>> {
    let info = wrap_info(user, key_version, holder);
    let (enc, ct) = hpke::single_shot_seal_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        recipient,
        &info,
        dek,
        &[],
        rng,
    )
    .map_err(|_| CryptoError::Seal)?;
    let mut out = enc.to_bytes().to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Wrap a DEK for a holder.
pub fn wrap(
    recipient: &PublicKey,
    user: Uuid,
    key_version: u16,
    holder: &str,
    dek: &[u8; 32],
) -> Result<Vec<u8>> {
    let mut rng = OsRng;
    wrap_with_rng(recipient, user, key_version, holder, dek, &mut rng)
}

/// Unwrap a DEK.
pub fn unwrap(
    sk: &PrivateKey,
    user: Uuid,
    key_version: u16,
    holder: &str,
    wrapped: &[u8],
) -> Result<Dek> {
    if wrapped.len() != WRAPPED_LEN {
        return Err(CryptoError::Open);
    }
    let (enc, ct) = wrapped.split_at(ENC_LEN);
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| CryptoError::Open)?;
    let info = wrap_info(user, key_version, holder);
    let pt = Zeroizing::new(
        hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Base,
            sk,
            &enc,
            &info,
            ct,
            &[],
        )
        .map_err(|_| CryptoError::Open)?,
    );
    let mut dek = Zeroizing::new([0u8; 32]);
    if pt.len() != 32 {
        return Err(CryptoError::Open);
    }
    dek.copy_from_slice(&pt);
    Ok(dek)
}

/// The OS RNG as an hpke RNG.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRng;

impl hpke::rand_core::TryRng for OsRng {
    type Error = std::convert::Infallible;
    fn try_next_u32(&mut self) -> std::result::Result<u32, Self::Error> {
        let mut b = [0; 4];
        self.fill(&mut b);
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> std::result::Result<u64, Self::Error> {
        let mut b = [0; 8];
        self.fill(&mut b);
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> std::result::Result<(), Self::Error> {
        self.fill(dst);
        Ok(())
    }
}

impl hpke::rand_core::TryCryptoRng for OsRng {}

impl OsRng {
    fn fill(&self, dst: &mut [u8]) {
        // The OS RNG failing is unrecoverable; continuing with weak randomness is worse.
        if getrandom::fill(dst).is_err() {
            panic!("OS random number generator failed");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrap_round_trip_and_binding() {
        let (sk, pk) = derive_keypair(&[3; 32]);
        assert_eq!(public_key_bytes(&pk).len(), PUBLIC_KEY_LEN);
        let u = Uuid::from_u128(5);
        let dek = [9u8; 32];
        let w = wrap(&pk, u, 1, "device:a", &dek).unwrap();
        assert_eq!(w.len(), WRAPPED_LEN);
        assert_eq!(*unwrap(&sk, u, 1, "device:a", &w).unwrap(), dek);
        assert!(unwrap(&sk, u, 2, "device:a", &w).is_err());
        assert!(unwrap(&sk, u, 1, "device:b", &w).is_err());
        assert!(unwrap(&sk, Uuid::from_u128(6), 1, "device:a", &w).is_err());
        let (other, _) = derive_keypair(&[4; 32]);
        assert!(unwrap(&other, u, 1, "device:a", &w).is_err());
    }
}
