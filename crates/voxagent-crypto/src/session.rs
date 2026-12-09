//! Session handshake.
//!
//! 1. Client sends a fresh 32-byte `nonce` to `POST /v2/session`.
//! 2. The enclave replies with a session id `sid`, its X-Wing public key (generated at
//!    start-up, never stored), its build id and a quote whose report data starts with
//!    [`report_data`] `= SHA-256(nonce | enclave_pk | build_id)`.
//! 3. The client verifies the quote, then HPKE-seals a [`SessionOpen`] (JSON) to the
//!    enclave key with `info =` [`session_info`] and posts `enc | ct` to
//!    `POST /v2/session/{sid}/open`.
//! 4. Both sides derive the per-direction session keys from the HPKE exporter:
//!    `c2s = Export("voxagent/v1/c2s", 32)`, `s2c = Export("voxagent/v1/s2c", 32)`.
//!
//! The exporter replaces the `client_session_pubkey` of the first design draft: the HPKE
//! context already gives both sides the same fresh secret.

use crate::wrap::{ENC_LEN, Kem, PrivateKey, PublicKey};
use crate::{CryptoError, Dek, Result};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hpke::{
    Deserializable, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    rand_core::CryptoRng,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

/// `SHA-256(nonce | enclave_pk | build_id)`: the first 32 bytes of the quote's report data.
pub fn report_data(nonce: &[u8; 32], enclave_pk: &[u8], build_id: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(nonce);
    h.update(enclave_pk);
    h.update(build_id.as_bytes());
    h.finalize().into()
}

/// HPKE `info`: `"voxagent/v1/session" | len(sid) (u16 BE) | sid | nonce (32) | report_data (32)`.
pub fn session_info(sid: &str, nonce: &[u8; 32], report_data: &[u8; 32]) -> Vec<u8> {
    let s = sid.as_bytes();
    let mut i = Vec::with_capacity(19 + 2 + s.len() + 64);
    i.extend_from_slice(b"voxagent/v1/session");
    i.extend_from_slice(&u16::try_from(s.len()).unwrap_or(u16::MAX).to_be_bytes());
    i.extend_from_slice(s);
    i.extend_from_slice(nonce);
    i.extend_from_slice(report_data);
    i
}

/// One DEK released to the enclave.
#[derive(Serialize, Deserialize, Clone)]
pub struct ReleasedKey {
    /// Key version.
    pub key_version: u16,
    /// The DEK, base64.
    pub dek: String,
}

impl std::fmt::Debug for ReleasedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReleasedKey(v{})", self.key_version)
    }
}

impl Drop for ReleasedKey {
    fn drop(&mut self) {
        self.dek.zeroize();
    }
}

impl ReleasedKey {
    /// Encode a DEK.
    pub fn new(key_version: u16, dek: &[u8; 32]) -> Self {
        Self {
            key_version,
            dek: B64.encode(dek),
        }
    }

    /// Decode the DEK.
    pub fn dek(&self) -> Result<Dek> {
        let raw = Zeroizing::new(B64.decode(&self.dek).map_err(|_| CryptoError::Key)?);
        let mut k = Zeroizing::new([0u8; 32]);
        if raw.len() != 32 {
            return Err(CryptoError::Key);
        }
        k.copy_from_slice(&raw);
        Ok(k)
    }
}

/// What the client releases to the enclave (sealed).
#[derive(Serialize, Deserialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct SessionOpen {
    /// The user's access token.
    pub access_token: String,
    /// DEKs; the highest version is current. May be empty (no content access; compaction
    /// and other content work is skipped).
    pub keys: Vec<ReleasedKey>,
}

impl Drop for SessionOpen {
    fn drop(&mut self) {
        self.access_token.zeroize();
    }
}

/// Per-direction session keys.
pub struct SessionKeys {
    /// Client to server.
    pub c2s: Zeroizing<[u8; 32]>,
    /// Server to client.
    pub s2c: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for SessionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKeys(..)")
    }
}

fn keys_from(export: impl Fn(&[u8], &mut [u8]) -> Result<()>) -> Result<SessionKeys> {
    let mut c2s = Zeroizing::new([0u8; 32]);
    let mut s2c = Zeroizing::new([0u8; 32]);
    export(b"voxagent/v1/c2s", &mut *c2s)?;
    export(b"voxagent/v1/s2c", &mut *s2c)?;
    Ok(SessionKeys { c2s, s2c })
}

/// Client side: seal the [`SessionOpen`] and derive the session keys.
pub fn client_open_with_rng(
    enclave_pk: &PublicKey,
    info: &[u8],
    open: &SessionOpen,
    rng: &mut impl CryptoRng,
) -> Result<(Vec<u8>, SessionKeys)> {
    let (enc, mut ctx) = hpke::setup_sender_with_rng::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        enclave_pk,
        info,
        rng,
    )
    .map_err(|_| CryptoError::Seal)?;
    let pt = Zeroizing::new(serde_json::to_vec(open).map_err(|_| CryptoError::Seal)?);
    let ct = ctx.seal(&pt, &[]).map_err(|_| CryptoError::Seal)?;
    let keys = keys_from(|label, out| ctx.export(label, out).map_err(|_| CryptoError::Seal))?;
    let mut msg = enc.to_bytes().to_vec();
    msg.extend_from_slice(&ct);
    Ok((msg, keys))
}

/// Client side with the OS RNG.
pub fn client_open(
    enclave_pk: &PublicKey,
    info: &[u8],
    open: &SessionOpen,
) -> Result<(Vec<u8>, SessionKeys)> {
    client_open_with_rng(enclave_pk, info, open, &mut crate::wrap::OsRng)
}

/// Enclave side: open the client's message and derive the session keys.
pub fn enclave_accept(
    sk: &PrivateKey,
    info: &[u8],
    msg: &[u8],
) -> Result<(SessionOpen, SessionKeys)> {
    if msg.len() <= ENC_LEN {
        return Err(CryptoError::Open);
    }
    let (enc, ct) = msg.split_at(ENC_LEN);
    let enc = <Kem as hpke::Kem>::EncappedKey::from_bytes(enc).map_err(|_| CryptoError::Open)?;
    let mut ctx =
        hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(&OpModeR::Base, sk, &enc, info)
            .map_err(|_| CryptoError::Open)?;
    let pt = Zeroizing::new(ctx.open(ct, &[]).map_err(|_| CryptoError::Open)?);
    let open: SessionOpen = serde_json::from_slice(&pt).map_err(|_| CryptoError::Open)?;
    let keys = keys_from(|label, out| ctx.export(label, out).map_err(|_| CryptoError::Open))?;
    Ok((open, keys))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wrap::{derive_keypair, public_key_bytes};

    #[test]
    fn handshake_agrees() {
        let (sk, pk) = derive_keypair(&[1; 32]);
        let nonce = [2; 32];
        let rd = report_data(&nonce, &public_key_bytes(&pk), "build-1");
        let info = session_info("r1.abc", &nonce, &rd);
        let open = SessionOpen {
            access_token: "tok".into(),
            keys: vec![ReleasedKey::new(1, &[5; 32])],
        };
        let (msg, ck) = client_open(&pk, &info, &open).unwrap();
        let (got, sk2) = enclave_accept(&sk, &info, &msg).unwrap();
        assert_eq!(got.access_token, "tok");
        assert_eq!(*got.keys[0].dek().unwrap(), [5; 32]);
        assert_eq!(*ck.c2s, *sk2.c2s);
        assert_eq!(*ck.s2c, *sk2.s2c);
        assert_ne!(*ck.c2s, *ck.s2c);
        // A different nonce (replayed handshake) fails.
        let info2 = session_info("r1.abc", &[3; 32], &rd);
        assert!(enclave_accept(&sk, &info2, &msg).is_err());
    }
}
