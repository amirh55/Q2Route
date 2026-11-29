//! Current-user DPAPI protection for proxy credentials.

use q2route_core::config::SecretCodec;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

const ENTROPY: &[u8] = b"Q2Route proxy password v1";
const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Protects secrets as the calling account (SYSTEM in the service).
pub struct DpapiCodec;

impl SecretCodec for DpapiCodec {
    fn seal(&self, plain: &str) -> Result<String, String> {
        let input = input_blob(plain.as_bytes())?;
        let entropy = input_blob(ENTROPY)?;
        let mut output = LocalBlob::default();
        // SAFETY: input/entropy borrow live slices; output owns DPAPI's allocation.
        unsafe {
            CryptProtectData(
                &input,
                None,
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        }
        .map_err(|_| "DPAPI protection failed".to_string())?;
        Ok(format!("dpapi:{}", encode_base64(output.bytes())))
    }

    fn validate_sealed(&self, sealed: &str) -> bool {
        sealed
            .strip_prefix("dpapi:")
            .and_then(|encoded| decode_base64(encoded).ok())
            .is_some_and(|bytes| valid_dpapi_envelope(&bytes).is_some())
    }

    fn open(&self, sealed: &str) -> Result<String, String> {
        let encoded = sealed
            .strip_prefix("dpapi:")
            .ok_or_else(|| "unsupported secret format".to_string())?;
        let encrypted = decode_base64(encoded)?;
        let plain = unprotect(&encrypted, ENTROPY)?;
        String::from_utf8(plain).map_err(|_| "DPAPI plaintext is not UTF-8".to_string())
    }
}

/// Parse the serialized DPAPI blob without consulting this account's keys.
/// Length-prefixed fields must consume the entire blob. This is structural
/// validation, not authentication: foreign keys/entropy remain recoverable.
fn valid_dpapi_envelope(mut bytes: &[u8]) -> Option<()> {
    fn take<'a>(bytes: &mut &'a [u8], len: usize) -> Option<&'a [u8]> {
        let (field, rest) = bytes.split_at_checked(len)?;
        *bytes = rest;
        Some(field)
    }
    fn word(bytes: &mut &[u8]) -> Option<u32> {
        Some(u32::from_le_bytes(take(bytes, 4)?.try_into().ok()?))
    }
    fn field<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
        let len = usize::try_from(word(bytes)?).ok()?;
        take(bytes, len)
    }
    const PROVIDER: &[u8] = &[
        0xD0, 0x8C, 0x9D, 0xDF, 0x01, 0x15, 0xD1, 0x11, 0x8C, 0x7A, 0x00, 0xC0, 0x4F, 0xC2, 0x97,
        0xEB,
    ];
    if word(&mut bytes)? != 1 || take(&mut bytes, 16)? != PROVIDER || word(&mut bytes)? != 1 {
        return None;
    }
    take(&mut bytes, 16)?; // Master-key GUID, possibly from another machine.
    word(&mut bytes)?; // Protection flags.
    if !field(&mut bytes)?.len().is_multiple_of(2) {
        // UTF-16 description.
        return None;
    }
    let cipher = word(&mut bytes)?;
    let cipher_bits = word(&mut bytes)?;
    let block_len = match (cipher, cipher_bits) {
        (0x6603, 192) => 8, // CALG_3DES (legacy Windows).
        (0x660E, 128) | (0x660F, 192) | (0x6610, 256) => 16, // AES.
        _ => return None,
    };
    if field(&mut bytes)?.is_empty() {
        return None;
    } // Salt.
    field(&mut bytes)?; // Optional strong-key material.
    let hash = word(&mut bytes)?;
    let hash_bits = word(&mut bytes)?;
    match (hash, hash_bits) {
        (0x8004, 160) | (0x800C, 256) | (0x800D, 384) | (0x800E, 512) => {}
        _ => return None,
    }
    field(&mut bytes)?; // Optional HMAC material.
    let ciphertext = field(&mut bytes)?;
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(block_len) {
        return None;
    }
    if field(&mut bytes)?.is_empty() || !bytes.is_empty() {
        // Signature.
        return None;
    }
    Some(())
}

fn input_blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, String> {
    Ok(CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(bytes.len()).map_err(|_| "secret is too large".to_string())?,
        // DPAPI treats this input buffer as read-only despite the Win32 signature.
        pbData: bytes.as_ptr().cast_mut(),
    })
}

#[derive(Default)]
struct LocalBlob(CRYPT_INTEGER_BLOB);

impl LocalBlob {
    fn bytes(&self) -> &[u8] {
        if self.0.cbData == 0 {
            return &[];
        }
        // SAFETY: successful DPAPI calls return cbData initialized bytes in pbData;
        // the allocation lives until this owner is dropped.
        unsafe { std::slice::from_raw_parts(self.0.pbData, self.0.cbData as usize) }
    }
}

impl Drop for LocalBlob {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: DPAPI output must be released with LocalFree, exactly once.
            unsafe {
                let _ = LocalFree(Some(HLOCAL(self.0.pbData.cast())));
            }
        }
    }
}

fn unprotect(encrypted: &[u8], entropy: &[u8]) -> Result<Vec<u8>, String> {
    let input = input_blob(encrypted)?;
    let entropy = input_blob(entropy)?;
    let mut output = LocalBlob::default();
    // SAFETY: input slices remain alive; output is owned and freed by LocalBlob.
    // No description is requested, so DPAPI allocates no description to release.
    unsafe {
        CryptUnprotectData(
            &input,
            None,
            Some(&entropy),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output.0,
        )
    }
    .map_err(|_| "DPAPI unprotection failed".to_string())?;
    Ok(output.bytes().to_vec())
}

fn encode_base64(bytes: &[u8]) -> String {
    let mut encoded = String::new();
    for chunk in bytes.chunks(3) {
        let a = chunk[0];
        let b = chunk.get(1).copied().unwrap_or(0);
        let c = chunk.get(2).copied().unwrap_or(0);
        encoded.push(ALPHABET[(a >> 2) as usize] as char);
        encoded.push(ALPHABET[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        encoded.push(if chunk.len() > 1 {
            ALPHABET[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        encoded.push(if chunk.len() > 2 {
            ALPHABET[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    encoded
}

fn decode_base64(encoded: &str) -> Result<Vec<u8>, String> {
    let invalid = || "invalid base64 secret".to_string();
    if !encoded.len().is_multiple_of(4) {
        return Err(invalid());
    }
    let sextet = |byte: u8| -> Result<u8, String> {
        ALPHABET
            .iter()
            .position(|&v| v == byte)
            .map(|v| v as u8)
            .ok_or_else(invalid)
    };
    let mut decoded = Vec::new();
    let (chunks, _) = encoded.as_bytes().as_chunks::<4>();
    let count = chunks.len();
    for (index, chunk) in chunks.iter().enumerate() {
        let a = sextet(chunk[0])?;
        let b = sextet(chunk[1])?;
        decoded.push((a << 2) | (b >> 4));
        if chunk[2] == b'=' {
            if chunk[3] != b'=' || index + 1 != count || b & 15 != 0 {
                return Err(invalid());
            }
        } else {
            let c = sextet(chunk[2])?;
            decoded.push((b << 4) | (c >> 2));
            if chunk[3] == b'=' {
                if index + 1 != count || c & 3 != 0 {
                    return Err(invalid());
                }
            } else {
                decoded.push((c << 6) | sextet(chunk[3])?);
            }
        }
    }
    Ok(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use q2route_core::config::SecretCodec;

    #[test]
    fn current_user_round_trip() {
        for plain in ["", "hunter2", "fake password: \u{1f512} \u{00e9}"] {
            let sealed = DpapiCodec.seal(plain).unwrap();
            assert!(sealed.starts_with("dpapi:"));
            assert_eq!(DpapiCodec.open(&sealed).unwrap(), plain);
        }
    }

    #[test]
    fn wrong_entropy_cannot_open() {
        let sealed = DpapiCodec.seal("hunter2").unwrap();
        let encrypted = decode_base64(sealed.strip_prefix("dpapi:").unwrap()).unwrap();
        assert!(unprotect(&encrypted, b"Q2Route deliberately wrong test entropy").is_err());
    }

    #[test]
    fn sealed_validation_rejects_non_dpapi_and_truncated_envelopes() {
        for invalid in [
            "",
            "plaintext",
            "dpapi:",
            "dpapi:Zg==",
            "dpapi:!!!!",
            "dpapi:Zh==",
        ] {
            assert!(!DpapiCodec.validate_sealed(invalid), "accepted {invalid:?}");
        }
        let sealed = DpapiCodec.seal("validation-test").unwrap();
        assert!(DpapiCodec.validate_sealed(&sealed));
        let bytes = decode_base64(sealed.strip_prefix("dpapi:").unwrap()).unwrap();
        for end in 0..bytes.len() {
            assert!(!DpapiCodec.validate_sealed(&format!("dpapi:{}", encode_base64(&bytes[..end]))));
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(!DpapiCodec.validate_sealed(&format!("dpapi:{}", encode_base64(&trailing))));
        for offset in [0, 4, 20, 44] {
            let mut corrupt = bytes.clone();
            corrupt[offset..offset + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(!DpapiCodec.validate_sealed(&format!("dpapi:{}", encode_base64(&corrupt))));
        }
    }

    #[test]
    fn sealed_validation_preserves_unavailable_keys_and_wrong_entropy() {
        let input = input_blob(b"foreign-entropy-secret").unwrap();
        let entropy = input_blob(b"different application entropy").unwrap();
        let mut output = LocalBlob::default();
        // SAFETY: input and entropy borrow live slices; output owns the allocation.
        unsafe {
            CryptProtectData(
                &input,
                None,
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output.0,
            )
        }
        .unwrap();
        let sealed = format!("dpapi:{}", encode_base64(output.bytes()));
        assert!(DpapiCodec.open(&sealed).is_err());
        assert!(DpapiCodec.validate_sealed(&sealed));
        // A foreign machine/account has an unavailable master-key GUID. Envelope
        // validation must not require decrypting with this account's key ring.
        let mut foreign = output.bytes().to_vec();
        foreign[24..40].fill(0xA5);
        let sealed = format!("dpapi:{}", encode_base64(&foreign));
        assert!(DpapiCodec.open(&sealed).is_err());
        assert!(DpapiCodec.validate_sealed(&sealed));
    }

    #[test]
    fn base64_known_vectors() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(encode_base64(plain.as_bytes()), encoded);
            assert_eq!(decode_base64(encoded).unwrap(), plain.as_bytes());
        }
        let all_bytes: Vec<u8> = (0..=255).collect();
        assert_eq!(
            decode_base64(&encode_base64(&all_bytes)).unwrap(),
            all_bytes
        );
    }

    #[test]
    fn rejects_noncanonical_base64() {
        for invalid in [
            "Zg",
            "Zg=",
            "Zg===",
            " Zg==",
            "Zg==\n",
            "Zg-_",
            "=m9v",
            "Zm=v",
            "Zg==AAAA",
            "Zh==",
            "Zm9=",
            "\u{00e9}===",
        ] {
            assert!(decode_base64(invalid).is_err(), "accepted {invalid:?}");
        }
    }

    #[test]
    fn rejects_missing_prefix_and_invalid_payload() {
        for invalid in [
            "",
            "hunter2",
            "DPAPI:AAAA",
            "dpapi:",
            "dpapi:!@#$",
            "dpapi:Zg==",
        ] {
            assert!(DpapiCodec.open(invalid).is_err());
        }
    }
}
