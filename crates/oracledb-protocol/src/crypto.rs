#![forbid(unsafe_code)]

//! The O5LOGON password exchange (reference `messages/auth.pyx`), over a
//! caller-supplied [`CryptoProvider`].
//!
//! The protocol shaping (salts, PKCS#7-style padding, upper-hex forms and
//! truncations, the 11g/12c branches) lives here; every primitive (PBKDF2,
//! SHA-512/SHA-1/MD5, AES-256-CBC, random bytes) is the provider's. The
//! `*_with` functions take the provider explicitly; the provider-less
//! `generate_verifier`, `encrypt_change_password_pair` and
//! `verify_server_response` exist only with the `rustcrypto` feature and use
//! [`rustcrypto::RustCrypto`].

use hex::FromHex;

use crate::thin::{TNS_VERIFIER_TYPE_11G_1, TNS_VERIFIER_TYPE_11G_2, TNS_VERIFIER_TYPE_12C};
use crate::{ProtocolError, Result};

pub mod provider;
#[cfg(feature = "rustcrypto")]
pub mod rustcrypto;

pub use provider::{BlockCipher, CryptoError, CryptoProvider, HashAlg};

/// The AES-256-CBC IV O5LOGON uses for every encryption: all zero.
const ZERO_IV: [u8; 16] = [0u8; 16];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedPassword {
    pub session_key: String,
    pub speedy_key: Option<String>,
    pub password: String,
    pub combo_key: Vec<u8>,
}

/// [`generate_verifier_with`] over [`rustcrypto::RustCrypto`].
///
/// # Errors
/// As [`generate_verifier_with`].
#[cfg(feature = "rustcrypto")]
pub fn generate_verifier(
    password: &[u8],
    session_data: &std::collections::BTreeMap<String, String>,
    verifier_type: u32,
) -> Result<EncryptedPassword> {
    generate_verifier_with(
        &rustcrypto::RustCrypto,
        password,
        session_data,
        verifier_type,
    )
}

/// The client half of O5LOGON: derives the password hash from the server's
/// verifier data, recovers the server session key half, draws the client half,
/// derives the combo key and encrypts the password (and, for 12c, the speedy
/// key) under it. Every primitive is `provider`'s; random bytes are drawn in a
/// fixed order (client session key half, then the 12c speedy-key salt, then the
/// password salt).
///
/// # Errors
/// [`ProtocolError::MissingAuthParameter`] for a missing or malformed `AUTH_*`
/// value, [`ProtocolError::UnsupportedVerifier`] for an unknown verifier type,
/// [`ProtocolError::InvalidAesKey`] when the derived key is not an AES-256 key
/// (the 11g 24-byte hash), [`ProtocolError::Crypto`] when the provider refuses
/// or fails.
pub fn generate_verifier_with(
    provider: &dyn CryptoProvider,
    password: &[u8],
    session_data: &std::collections::BTreeMap<String, String>,
    verifier_type: u32,
) -> Result<EncryptedPassword> {
    let verifier_data = decode_session_hex(session_data, "AUTH_VFR_DATA")?;
    let (key_len, password_hash, password_key) = match verifier_type {
        TNS_VERIFIER_TYPE_12C => {
            let iterations = parse_session_u32(session_data, "AUTH_PBKDF2_VGEN_COUNT")?;
            let mut salt = verifier_data.clone();
            salt.extend_from_slice(b"AUTH_PBKDF2_SPEEDY_KEY");
            let mut password_key = [0u8; 64];
            provider.pbkdf2_hmac(
                HashAlg::Sha512,
                password,
                &salt,
                iterations,
                &mut password_key,
            )?;
            let mut hash = [0u8; 64];
            provider.digest(
                HashAlg::Sha512,
                &[&password_key[..], &verifier_data[..]],
                &mut hash,
            )?;
            (32usize, hash[..32].to_vec(), Some(password_key.to_vec()))
        }
        TNS_VERIFIER_TYPE_11G_1 | TNS_VERIFIER_TYPE_11G_2 => {
            let mut hash = vec![0u8; 20];
            provider.digest(HashAlg::Sha1, &[password, &verifier_data[..]], &mut hash)?;
            hash.extend_from_slice(&[0, 0, 0, 0]);
            (24usize, hash, None)
        }
        other => {
            return Err(ProtocolError::UnsupportedVerifier {
                verifier_type: other,
            })
        }
    };

    let encoded_server_key = decode_session_hex(session_data, "AUTH_SESSKEY")?;
    let session_key_part_a = decrypt_cbc_raw(provider, &password_hash, &encoded_server_key)?;
    let mut session_key_part_b = vec![0u8; session_key_part_a.len()];
    fill_random(provider, &mut session_key_part_b)?;
    let encoded_client_key = encrypt_cbc(provider, &password_hash, &session_key_part_b, false)?;

    let (session_key, combo_key) = if session_key_part_a.len() == 48 {
        let session_key = hex_upper_truncated(&encoded_client_key, 96);
        let mut mixed = [0u8; 24];
        for ix in 16..40 {
            mixed[ix - 16] = session_key_part_a[ix] ^ session_key_part_b[ix];
        }
        let mut first = [0u8; 16];
        provider.digest(HashAlg::Md5, &[&mixed[..16]], &mut first)?;
        let mut second = [0u8; 16];
        provider.digest(HashAlg::Md5, &[&mixed[16..]], &mut second)?;
        let mut combo = first.to_vec();
        combo.extend_from_slice(&second);
        combo.truncate(key_len);
        (session_key, combo)
    } else {
        let session_key = hex_upper_truncated(&encoded_client_key, 64);
        let salt = decode_session_hex(session_data, "AUTH_PBKDF2_CSK_SALT")?;
        let iterations = parse_session_u32(session_data, "AUTH_PBKDF2_SDER_COUNT")?;
        if session_key_part_a.len() < key_len || session_key_part_b.len() < key_len {
            return Err(ProtocolError::TtcDecode("session key too short"));
        }
        let mut temp_key = session_key_part_b[..key_len].to_vec();
        temp_key.extend_from_slice(&session_key_part_a[..key_len]);
        let temp_key_hex = hex_upper(&temp_key);
        let mut combo_key = vec![0u8; key_len];
        provider.pbkdf2_hmac(
            HashAlg::Sha512,
            temp_key_hex.as_bytes(),
            &salt,
            iterations,
            &mut combo_key,
        )?;
        (session_key, combo_key)
    };

    let speedy_key = if matches!(verifier_type, TNS_VERIFIER_TYPE_12C) {
        let password_key =
            password_key.ok_or(ProtocolError::TtcDecode("missing 12c password key"))?;
        let mut salt = [0u8; 16];
        fill_random(provider, &mut salt)?;
        let mut plain = salt.to_vec();
        plain.extend_from_slice(&password_key);
        let encrypted = encrypt_cbc(provider, &combo_key, &plain, false)?;
        Some(hex_upper_truncated(&encrypted, 160))
    } else {
        None
    };

    let mut salt = [0u8; 16];
    fill_random(provider, &mut salt)?;
    let mut password_with_salt = salt.to_vec();
    password_with_salt.extend_from_slice(password);
    let encrypted_password = encrypt_cbc(provider, &combo_key, &password_with_salt, false)?;

    Ok(EncryptedPassword {
        session_key,
        speedy_key,
        password: hex_upper(&encrypted_password),
        combo_key,
    })
}

/// [`encrypt_change_password_pair_with`] over [`rustcrypto::RustCrypto`].
///
/// # Errors
/// As [`encrypt_change_password_pair_with`].
#[cfg(feature = "rustcrypto")]
pub fn encrypt_change_password_pair(
    combo_key: &[u8],
    old_password: &[u8],
    new_password: &[u8],
) -> Result<(String, String)> {
    encrypt_change_password_pair_with(
        &rustcrypto::RustCrypto,
        combo_key,
        old_password,
        new_password,
    )
}

/// Encrypt the old/new password pair with the session combo key for the
/// change-password call (reference messages/auth.pyx `_encrypt_passwords`:
/// one shared random salt, AES-CBC under `_combo_key`, upper-hex encoding).
///
/// # Errors
/// [`ProtocolError::InvalidAesKey`] for a combo key that is not 32 bytes,
/// [`ProtocolError::Crypto`] when the provider refuses or fails.
pub fn encrypt_change_password_pair_with(
    provider: &dyn CryptoProvider,
    combo_key: &[u8],
    old_password: &[u8],
    new_password: &[u8],
) -> Result<(String, String)> {
    let mut salt = [0u8; 16];
    fill_random(provider, &mut salt)?;
    let mut old_with_salt = salt.to_vec();
    old_with_salt.extend_from_slice(old_password);
    let encrypted_old = encrypt_cbc(provider, combo_key, &old_with_salt, false)?;
    let mut new_with_salt = salt.to_vec();
    new_with_salt.extend_from_slice(new_password);
    let encrypted_new = encrypt_cbc(provider, combo_key, &new_with_salt, false)?;
    Ok((hex_upper(&encrypted_old), hex_upper(&encrypted_new)))
}

/// [`verify_server_response_with`] over [`rustcrypto::RustCrypto`].
///
/// # Errors
/// As [`verify_server_response_with`].
#[cfg(feature = "rustcrypto")]
pub fn verify_server_response(
    combo_key: &[u8],
    session_data: &std::collections::BTreeMap<String, String>,
) -> Result<()> {
    verify_server_response_with(&rustcrypto::RustCrypto, combo_key, session_data)
}

/// The O5LOGON mutual-authentication check: `AUTH_SVR_RESPONSE`, decrypted
/// under the combo key, must carry `SERVER_TO_CLIENT` at bytes 16..32.
///
/// # Errors
/// [`ProtocolError::InvalidServerResponse`] for a missing, non-hex or
/// non-matching response; the AES errors of the decryption otherwise.
pub fn verify_server_response_with(
    provider: &dyn CryptoProvider,
    combo_key: &[u8],
    session_data: &std::collections::BTreeMap<String, String>,
) -> Result<()> {
    let Some(response_hex) = session_data.get("AUTH_SVR_RESPONSE") else {
        return Err(ProtocolError::InvalidServerResponse);
    };
    let encoded_response =
        Vec::from_hex(response_hex).map_err(|_| ProtocolError::InvalidServerResponse)?;
    let response = decrypt_cbc_raw(provider, combo_key, &encoded_response)?;
    if response.get(16..32) == Some(b"SERVER_TO_CLIENT") {
        Ok(())
    } else {
        Err(ProtocolError::InvalidServerResponse)
    }
}

fn decode_session_hex(
    session_data: &std::collections::BTreeMap<String, String>,
    key: &'static str,
) -> Result<Vec<u8>> {
    let value = session_data
        .get(key)
        .ok_or(ProtocolError::MissingAuthParameter { key })?;
    Vec::from_hex(value).map_err(|_| ProtocolError::MissingAuthParameter { key })
}

fn parse_session_u32(
    session_data: &std::collections::BTreeMap<String, String>,
    key: &'static str,
) -> Result<u32> {
    session_data
        .get(key)
        .ok_or(ProtocolError::MissingAuthParameter { key })?
        .parse()
        .map_err(|_| ProtocolError::MissingAuthParameter { key })
}

/// Random bytes from the provider; an empty buffer asks nothing (the provider
/// contract never sees a zero-length request).
fn fill_random(provider: &dyn CryptoProvider, out: &mut [u8]) -> Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    provider.fill_random(out)?;
    Ok(())
}

/// Pads `plain_text` to a whole number of AES blocks (always at least one byte
/// of padding: PKCS#7 values, or zeros) and AES-256-CBC encrypts it under a
/// zero IV.
fn encrypt_cbc(
    provider: &dyn CryptoProvider,
    key: &[u8],
    plain_text: &[u8],
    zeros: bool,
) -> Result<Vec<u8>> {
    let mut data = plain_text.to_vec();
    let pad_len = 16 - (data.len() % 16);
    if zeros {
        data.extend(std::iter::repeat_n(0, pad_len));
    } else {
        data.extend(std::iter::repeat_n(pad_len as u8, pad_len));
    }
    if key.len() != BlockCipher::Aes256.key_len() {
        return Err(ProtocolError::InvalidAesKey);
    }
    let mut out = Vec::with_capacity(data.len());
    provider.cbc_encrypt(BlockCipher::Aes256, key, &ZERO_IV, &data, &mut out)?;
    if out.len() != data.len() {
        return Err(ProtocolError::Crypto(CryptoError::Failed(
            std::borrow::Cow::Borrowed("AES-CBC output length"),
        )));
    }
    Ok(out)
}

/// AES-256-CBC decryption under a zero IV, no padding removed.
fn decrypt_cbc_raw(
    provider: &dyn CryptoProvider,
    key: &[u8],
    encrypted_text: &[u8],
) -> Result<Vec<u8>> {
    if !encrypted_text.len().is_multiple_of(16) {
        return Err(ProtocolError::TtcDecode(
            "AES-CBC ciphertext length is not block aligned",
        ));
    }
    if key.len() != BlockCipher::Aes256.key_len() {
        return Err(ProtocolError::InvalidAesKey);
    }
    let mut out = Vec::with_capacity(encrypted_text.len());
    provider.cbc_decrypt(BlockCipher::Aes256, key, &ZERO_IV, encrypted_text, &mut out)?;
    if out.len() != encrypted_text.len() {
        return Err(ProtocolError::Crypto(CryptoError::Failed(
            std::borrow::Cow::Borrowed("AES-CBC output length"),
        )));
    }
    Ok(out)
}

fn hex_upper(bytes: &[u8]) -> String {
    hex::encode_upper(bytes)
}

fn hex_upper_truncated(bytes: &[u8], chars: usize) -> String {
    let mut text = hex_upper(bytes);
    text.truncate(chars);
    text
}

#[cfg(all(test, feature = "rustcrypto"))]
mod rustcrypto_tests;

#[cfg(test)]
mod provider_tests;
