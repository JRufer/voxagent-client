//! Getting the data key to a new device without the server ever holding it.
//!
//! - **Recovery code.** The first device makes a random code (128 bits, shown once as 26
//!   letters and digits in groups of four) and wraps the data key to a key pair derived from
//!   it (holder `recovery`). Typing the code on a new device unwraps that copy.
//! - **Pairing code.** A new device shows a code made from its own public key; the user types
//!   it on a device that already has the key, which then wraps the data key to that public
//!   key. The code has 60 bits of the key's hash, so a server that swapped in its own key
//!   would have to find one with the same code (about 2^60 key generations).
//!
//! Codes use Crockford's base32 (no I, L, O or U), so they read aloud and type without
//! confusion; typing is forgiving about case, spaces, dashes and look-alikes.

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::wrap;
use crate::{CryptoError, Result};

/// The holder name of the recovery copy of the data key.
pub const RECOVERY_HOLDER: &str = "recovery";
/// Bytes of randomness in a recovery code.
pub const RECOVERY_BYTES: usize = 16;
/// Characters in a pairing code (5 bits each: 60 bits).
pub const PAIRING_CHARS: usize = 12;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn encode(bytes: &[u8], chars: usize) -> String {
    let mut out = String::with_capacity(chars);
    let (mut buf, mut bits) = (0u64, 0u32);
    for &b in bytes {
        if out.len() == chars {
            return out;
        }
        buf = (buf << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 && out.len() < chars {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 31) as usize] as char);
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 && out.len() < chars {
        out.push(ALPHABET[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Typed text as code characters: case, spaces and dashes ignored; I/L read as 1, O as 0.
/// `None` when something else is in it.
fn normalise(typed: &str) -> Option<String> {
    let mut out = String::new();
    for c in typed.chars() {
        let c = match c.to_ascii_uppercase() {
            ' ' | '-' | '\t' => continue,
            'I' | 'L' => '1',
            'O' => '0',
            c if ALPHABET.contains(&(c as u8)) && c.is_ascii() => c,
            _ => return None,
        };
        out.push(c);
    }
    Some(out)
}

fn decode(chars: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut buf, mut bits) = (0u64, 0u32);
    for c in chars.bytes() {
        let v = ALPHABET.iter().position(|&a| a == c)? as u64;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(out)
}

/// Groups of four, joined by dashes.
fn grouped(s: &str) -> String {
    s.as_bytes()
        .chunks(4)
        .map(|c| String::from_utf8_lossy(c).into_owned())
        .collect::<Vec<_>>()
        .join("-")
}

/// A new recovery code, as shown to the user (`XXXX-XXXX-...-XX`).
///
/// # Errors
/// No OS randomness.
pub fn new_recovery_code() -> Result<String> {
    let mut b = Zeroizing::new([0u8; RECOVERY_BYTES]);
    crate::random_bytes(&mut *b)?;
    Ok(recovery_code_from_bytes(&b))
}

/// The recovery code for these bytes (test vectors).
pub fn recovery_code_from_bytes(bytes: &[u8; RECOVERY_BYTES]) -> String {
    grouped(&encode(bytes, 26))
}

/// The recovery key pair for a typed recovery code.
///
/// # Errors
/// Not a recovery code (wrong length or characters).
pub fn recovery_keypair(typed: &str) -> Result<(wrap::PrivateKey, wrap::PublicKey)> {
    let chars = normalise(typed)
        .filter(|c| c.len() == 26)
        .ok_or(CryptoError::Key)?;
    let bytes = Zeroizing::new(decode(&chars).ok_or(CryptoError::Key)?);
    if bytes.len() != RECOVERY_BYTES {
        return Err(CryptoError::Key);
    }
    let hk = Hkdf::<Sha256>::new(Some(b"voxagent/v1/recovery"), &bytes);
    let mut seed = Zeroizing::new([0u8; 32]);
    hk.expand(b"recovery key pair", &mut *seed)
        .map_err(|_| CryptoError::Key)?;
    Ok(wrap::derive_keypair(&*seed))
}

/// The pairing code a new device shows for its public key (`XXXX-XXXX-XXXX`).
pub fn pairing_code(public_key: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"voxagent/v1/pairing");
    h.update(public_key);
    grouped(&encode(&h.finalize(), PAIRING_CHARS))
}

/// Whether `typed` is the pairing code of `public_key` (forgiving about how it was typed).
pub fn pairing_code_matches(typed: &str, public_key: &[u8]) -> bool {
    let want = pairing_code(public_key).replace('-', "");
    normalise(typed).is_some_and(|t| {
        // Constant time over the code's length.
        t.len() == want.len()
            && t.bytes()
                .zip(want.bytes())
                .fold(0u8, |a, (x, y)| a | (x ^ y))
                == 0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_codes_round_trip_and_forgive_typing() {
        let code = new_recovery_code().unwrap();
        assert_eq!(code.len(), 26 + 6);
        let (_, pk) = recovery_keypair(&code).unwrap();
        let typed = code
            .to_lowercase()
            .replace('-', " ")
            .replace('0', "o")
            .replace('1', "l");
        let (_, pk2) = recovery_keypair(&typed).unwrap();
        assert_eq!(wrap::public_key_bytes(&pk), wrap::public_key_bytes(&pk2));
        assert!(recovery_keypair(&code[..20]).is_err());
        assert!(recovery_keypair("not a code at all, really!!").is_err());
        assert!(recovery_keypair(&format!("{code}U")).is_err());
    }

    #[test]
    fn a_recovery_copy_opens_with_the_code_only() {
        let user = uuid::Uuid::nil();
        let dek = [9u8; 32];
        let code = new_recovery_code().unwrap();
        let (_, pk) = recovery_keypair(&code).unwrap();
        let w = wrap::wrap(&pk, user, 1, RECOVERY_HOLDER, &dek).unwrap();
        let (sk, _) = recovery_keypair(&code).unwrap();
        assert_eq!(
            *wrap::unwrap(&sk, user, 1, RECOVERY_HOLDER, &w).unwrap(),
            dek
        );
        let (other, _) = recovery_keypair(&new_recovery_code().unwrap()).unwrap();
        assert!(wrap::unwrap(&other, user, 1, RECOVERY_HOLDER, &w).is_err());
    }

    #[test]
    fn pairing_codes_name_one_key() {
        let (_, a) = wrap::generate_keypair().unwrap();
        let (_, b) = wrap::generate_keypair().unwrap();
        let (a, b) = (wrap::public_key_bytes(&a), wrap::public_key_bytes(&b));
        let code = pairing_code(&a);
        assert_eq!(code.len(), 14);
        assert!(pairing_code_matches(&code, &a));
        assert!(pairing_code_matches(
            &code.to_lowercase().replace('-', ""),
            &a
        ));
        assert!(!pairing_code_matches(&code, &b));
        assert!(!pairing_code_matches(&code[..9], &a));
        assert!(!pairing_code_matches("", &a));
    }

    #[test]
    fn base32_is_crockfords() {
        assert_eq!(encode(&[0xff; 5], 8), "ZZZZZZZZ");
        assert_eq!(encode(&[0; 5], 8), "00000000");
        assert_eq!(decode("ZZZZZZZZ").unwrap(), vec![0xff; 5]);
        assert_eq!(normalise("ab-cd il o").unwrap(), "ABCD110");
        assert!(normalise("U").is_none());
    }
}
