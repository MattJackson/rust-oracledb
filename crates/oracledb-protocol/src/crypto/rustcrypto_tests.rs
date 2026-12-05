//! The O5LOGON tests over the RustCrypto provider (feature `rustcrypto`): the
//! pre-seam error-path tests, unchanged in substance, plus golden vectors.
use super::rustcrypto::RustCrypto;
use super::*;

// This module had zero tests before H5: every error variant this file can
// raise (MissingAuthParameter, UnsupportedVerifier, InvalidAesKey,
// InvalidServerResponse) is server-response-driven — a hostile or buggy
// listener controls `session_data`, so a missing/malformed AUTH_* key must
// fail closed with the right typed error, never panic.

#[test]
fn generate_verifier_rejects_missing_auth_vfr_data() {
    let session_data = std::collections::BTreeMap::new();
    let err = generate_verifier(b"password", &session_data, TNS_VERIFIER_TYPE_12C)
        .expect_err("missing AUTH_VFR_DATA must be rejected");
    assert!(
        matches!(
            err,
            ProtocolError::MissingAuthParameter {
                key: "AUTH_VFR_DATA"
            }
        ),
        "got {err:?}"
    );
}

#[test]
fn generate_verifier_rejects_non_hex_auth_vfr_data() {
    let mut session_data = std::collections::BTreeMap::new();
    session_data.insert("AUTH_VFR_DATA".to_string(), "not-hex!!".to_string());
    let err = generate_verifier(b"password", &session_data, TNS_VERIFIER_TYPE_12C)
        .expect_err("non-hex AUTH_VFR_DATA must be rejected");
    assert!(
        matches!(
            err,
            ProtocolError::MissingAuthParameter {
                key: "AUTH_VFR_DATA"
            }
        ),
        "got {err:?}"
    );
}

#[test]
fn generate_verifier_rejects_unsupported_verifier_type() {
    let mut session_data = std::collections::BTreeMap::new();
    session_data.insert("AUTH_VFR_DATA".to_string(), "aabbcc".to_string());
    let bogus_verifier_type = 0x9999;
    let err = generate_verifier(b"password", &session_data, bogus_verifier_type)
        .expect_err("unknown verifier type must be rejected");
    assert!(
        matches!(
            err,
            ProtocolError::UnsupportedVerifier {
                verifier_type: 0x9999
            }
        ),
        "got {err:?}"
    );
}

#[test]
fn verify_server_response_rejects_missing_auth_svr_response() {
    let session_data = std::collections::BTreeMap::new();
    let err = verify_server_response(&[0u8; 32], &session_data)
        .expect_err("missing AUTH_SVR_RESPONSE must be rejected");
    assert!(
        matches!(err, ProtocolError::InvalidServerResponse),
        "got {err:?}"
    );
}

#[test]
fn verify_server_response_rejects_non_hex_auth_svr_response() {
    let mut session_data = std::collections::BTreeMap::new();
    session_data.insert("AUTH_SVR_RESPONSE".to_string(), "zz-not-hex".to_string());
    let err = verify_server_response(&[0u8; 32], &session_data)
        .expect_err("non-hex AUTH_SVR_RESPONSE must be rejected");
    assert!(
        matches!(err, ProtocolError::InvalidServerResponse),
        "got {err:?}"
    );
}

#[test]
fn verify_server_response_rejects_content_mismatch() {
    // A server response that decrypts cleanly under the shared combo key
    // but does not carry the "SERVER_TO_CLIENT" marker at bytes 16..32
    // must still be rejected — a server that can complete the handshake
    // crypto but skips the marker (or a MITM without the key trying
    // garbage) does not get treated as verified.
    let combo_key = [0x42u8; 32];
    let plain = b"0123456789ABCDEFNOT_SERVER_RESP!"; // 33 bytes; [16..32] != marker
    let ciphertext = encrypt_cbc(&RustCrypto, &combo_key, plain, true).expect("encrypt fixture");
    let mut session_data = std::collections::BTreeMap::new();
    session_data.insert("AUTH_SVR_RESPONSE".to_string(), hex_upper(&ciphertext));
    let err = verify_server_response(&combo_key, &session_data)
        .expect_err("mismatched server response content must be rejected");
    assert!(
        matches!(err, ProtocolError::InvalidServerResponse),
        "got {err:?}"
    );
}

#[test]
fn verify_server_response_accepts_the_matching_marker() {
    // Positive control for the mismatch test above: proves the assertion
    // is discriminating (the marker really does flip the outcome) rather
    // than `verify_server_response` always failing.
    let combo_key = [0x24u8; 32];
    let mut plain = vec![0u8; 16];
    plain.extend_from_slice(b"SERVER_TO_CLIENT");
    let ciphertext = encrypt_cbc(&RustCrypto, &combo_key, &plain, true).expect("encrypt fixture");
    let mut session_data = std::collections::BTreeMap::new();
    session_data.insert("AUTH_SVR_RESPONSE".to_string(), hex_upper(&ciphertext));
    verify_server_response(&combo_key, &session_data).expect("matching marker must be accepted");
}

#[test]
fn decrypt_cbc_raw_rejects_wrong_length_aes_key() {
    // AES-256 requires an exact 32-byte key; a combo key of any other
    // length (corrupted derivation, or a hostile/buggy server driving
    // this path with unexpected session data) must fail closed with a
    // typed error instead of panicking inside the `aes` crate.
    let short_key = [0u8; 10];
    let block_aligned_ciphertext = [0u8; 16];
    let err = decrypt_cbc_raw(&RustCrypto, &short_key, &block_aligned_ciphertext)
        .expect_err("wrong-length AES key must be rejected");
    assert!(matches!(err, ProtocolError::InvalidAesKey), "got {err:?}");
}

// ---------------------------------------------------------------------------
// Golden O5LOGON (12c) vectors.
//
// Computed independently with the OpenSSL 3 CLI (`openssl kdf PBKDF2`,
// `openssl dgst -sha512`, `openssl enc -aes-256-cbc -nopad`) from the fixed
// inputs below, and identical to what this crate produced before the provider
// seam (same primitives, same shaping). The random bytes the exchange draws
// are fixed by `FixedRandom`, in the order the exchange draws them: the client
// session key half (32), the speedy-key salt (16), the password salt (16).
// Any provider that reproduces these bytes is wire-identical.
// ---------------------------------------------------------------------------

pub(super) mod golden {
    pub const PASSWORD: &[u8] = b"Sample-Golden-Pw1";
    pub const NEW_PASSWORD: &[u8] = b"Sample-Golden-Pw2";
    pub const AUTH_VFR_DATA: &str = "A1B2C3D4E5F60718293A4B5C6D7E8F90";
    pub const AUTH_PBKDF2_VGEN_COUNT: &str = "4096";
    pub const AUTH_SESSKEY: &str =
        "00112233445566778899AABBCCDDEEFF102132435465768798A9BACBDCEDFE0F";
    pub const AUTH_PBKDF2_CSK_SALT: &str = "0F1E2D3C4B5A69788796A5B4C3D2E1F0";
    pub const AUTH_PBKDF2_SDER_COUNT: &str = "3";
    /// The client session key half, the speedy-key salt, the password salt.
    pub const RANDOM: &str = concat!(
        "C0C1C2C3C4C5C6C7C8C9CACBCCCDCECFD0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF",
        "5050505050505050A0A0A0A0A0A0A0A0",
        "1234567890ABCDEF1234567890ABCDEF",
    );
    /// PBKDF2-HMAC-SHA512(password, AUTH_VFR_DATA || "AUTH_PBKDF2_SPEEDY_KEY", 4096, 64).
    pub const PASSWORD_KEY: &str = "1E62FB7532F7BD7A102F2D5D151C591C0B18A12ABF9151D0ADEBD5F2AA4D13109A0B9C3047D9B0F6D7385387E8EB6D3ACA55B49F526461EFAF327B0CAE9C8CC6";
    /// SHA-512(password key || AUTH_VFR_DATA), first 32 bytes.
    pub const PASSWORD_HASH: &str =
        "DCC995E8259815B4624ED77A41CB31A8FAF9730CECCDD349D3D4643897989BDD";
    /// AES-256-CBC-decrypt(password hash, zero IV, AUTH_SESSKEY).
    pub const SESSION_KEY_PART_A: &str =
        "E17AB3B6013F369AD5591F43350771801A74B2766F10BE6EDA15F979B1EB1032";
    pub const SESSION_KEY: &str =
        "25F34B0E9B478E87326C0361D4FB399F177DA9B9090290386793B0CEBBCAA4C0";
    pub const COMBO_KEY: &str = "F05757370E675324A88FDD1BC2C82E576202D815681EEECB672326D0B0E7F1F4";
    pub const SPEEDY_KEY: &str = "F0A4E8E48E628B44F1762E3F95C773BA77B28E00FAAB04F50B7A5733B5D1F6494C4C8D7E580F2A8EDF8CA412A9BD6DABAC7B82C54C6FBC2BF1045DD959AA186E9B73D9629D7AA91959D265D28CE46ED5";
    pub const ENCRYPTED_PASSWORD: &str = "066772E6EFC4C00785E0C13272AEB7C413FBA88839863F02A6A07EA75C7ABD5D5C53EA884EF54DFBA0CAF004CE4BDFB2";
    /// AES-256-CBC(combo key, salt 99887766554433221100FFEEDDCCBBAA || "SERVER_TO_CLIENT", PKCS#7).
    pub const AUTH_SVR_RESPONSE: &str = "380EB20ACB2FF724C4EB7989084468BB6B20903583B50B5439C487F6A03C82CF60EE26798D5D6E5E3F1905631C3EBA9B";
    /// The change-password pair's one salt, then both encryptions under the combo key.
    pub const CHANGE_SALT: &str = "0102030405060708090A0B0C0D0E0F10";
    pub const CHANGE_OLD: &str = "AEDA81FD89B893158D0E264CC3463018CA2DE7AC9D7B73384FE8E1AE2168C41E50E2D72F2B36E0579C570069417C4C5E";
    pub const CHANGE_NEW: &str = "AEDA81FD89B893158D0E264CC3463018CA2DE7AC9D7B73384FE8E1AE2168C41E37B9456BB7D98D239E73A5D0FE5F26A0";

    pub fn session_data() -> std::collections::BTreeMap<String, String> {
        [
            ("AUTH_VFR_DATA", AUTH_VFR_DATA),
            ("AUTH_PBKDF2_VGEN_COUNT", AUTH_PBKDF2_VGEN_COUNT),
            ("AUTH_SESSKEY", AUTH_SESSKEY),
            ("AUTH_PBKDF2_CSK_SALT", AUTH_PBKDF2_CSK_SALT),
            ("AUTH_PBKDF2_SDER_COUNT", AUTH_PBKDF2_SDER_COUNT),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
    }
}

/// RustCrypto for every primitive, but random bytes from a fixed stream.
struct FixedRandom {
    stream: std::cell::RefCell<std::collections::VecDeque<u8>>,
}

impl FixedRandom {
    fn new(hex_stream: &str) -> Self {
        let bytes = Vec::from_hex(hex_stream).expect("hex stream");
        FixedRandom {
            stream: std::cell::RefCell::new(bytes.into()),
        }
    }
    fn left(&self) -> usize {
        self.stream.borrow().len()
    }
}

impl CryptoProvider for FixedRandom {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        RustCrypto.digest(alg, parts, out)
    }
    fn hmac(
        &self,
        alg: HashAlg,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        RustCrypto.hmac(alg, key, parts, out)
    }
    fn pbkdf2_hmac(
        &self,
        alg: HashAlg,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        RustCrypto.pbkdf2_hmac(alg, password, salt, iterations, out)
    }
    fn cbc_encrypt(
        &self,
        cipher: BlockCipher,
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        RustCrypto.cbc_encrypt(cipher, key, iv, data, out)
    }
    fn cbc_decrypt(
        &self,
        cipher: BlockCipher,
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        RustCrypto.cbc_decrypt(cipher, key, iv, data, out)
    }
    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        let mut stream = self.stream.borrow_mut();
        for byte in out.iter_mut() {
            *byte = stream.pop_front().expect("the fixed random stream ran dry");
        }
        Ok(())
    }
}

#[test]
fn golden_o5logon_12c_through_rustcrypto() {
    let provider = FixedRandom::new(golden::RANDOM);
    let encrypted = generate_verifier_with(
        &provider,
        golden::PASSWORD,
        &golden::session_data(),
        TNS_VERIFIER_TYPE_12C,
    )
    .expect("golden exchange");
    assert_eq!(
        provider.left(),
        0,
        "the exchange draws exactly 64 random bytes"
    );
    assert_eq!(encrypted.session_key, golden::SESSION_KEY);
    assert_eq!(hex_upper(&encrypted.combo_key), golden::COMBO_KEY);
    assert_eq!(encrypted.speedy_key.as_deref(), Some(golden::SPEEDY_KEY));
    assert_eq!(encrypted.password, golden::ENCRYPTED_PASSWORD);
}

#[test]
fn golden_intermediates_through_rustcrypto() {
    let vfr = Vec::from_hex(golden::AUTH_VFR_DATA).expect("hex");
    let mut salt = vfr.clone();
    salt.extend_from_slice(b"AUTH_PBKDF2_SPEEDY_KEY");
    let mut password_key = [0u8; 64];
    RustCrypto
        .pbkdf2_hmac(
            HashAlg::Sha512,
            golden::PASSWORD,
            &salt,
            4096,
            &mut password_key,
        )
        .expect("pbkdf2");
    assert_eq!(hex_upper(&password_key), golden::PASSWORD_KEY);
    let mut hash = [0u8; 64];
    RustCrypto
        .digest(HashAlg::Sha512, &[&password_key[..], &vfr[..]], &mut hash)
        .expect("sha512");
    assert_eq!(hex_upper(&hash[..32]), golden::PASSWORD_HASH);
    let server_key = Vec::from_hex(golden::AUTH_SESSKEY).expect("hex");
    let part_a = decrypt_cbc_raw(&RustCrypto, &hash[..32], &server_key).expect("decrypt");
    assert_eq!(hex_upper(&part_a), golden::SESSION_KEY_PART_A);
}

#[test]
fn golden_server_proof_and_change_pair_through_rustcrypto() {
    let combo = Vec::from_hex(golden::COMBO_KEY).expect("hex");
    let mut session = std::collections::BTreeMap::new();
    session.insert(
        "AUTH_SVR_RESPONSE".to_string(),
        golden::AUTH_SVR_RESPONSE.to_string(),
    );
    verify_server_response(&combo, &session).expect("the golden proof verifies");
    let provider = FixedRandom::new(golden::CHANGE_SALT);
    let (old, new) = encrypt_change_password_pair_with(
        &provider,
        &combo,
        golden::PASSWORD,
        golden::NEW_PASSWORD,
    )
    .expect("change pair");
    assert_eq!(provider.left(), 0, "one shared 16-byte salt");
    assert_eq!(old, golden::CHANGE_OLD);
    assert_eq!(new, golden::CHANGE_NEW);
}

#[test]
fn rustcrypto_matches_published_vectors() {
    // RFC 6070-style PBKDF2-HMAC-SHA512 ("password", "salt", 1, 64).
    let mut out = [0u8; 64];
    RustCrypto
        .pbkdf2_hmac(HashAlg::Sha512, b"password", b"salt", 1, &mut out)
        .expect("pbkdf2");
    assert_eq!(
        hex::encode(out),
        "867f70cf1ade02cff3752599a3a53dc4af34c7a669815ae5d513554e1c8cf252c02d470a285a0501bad999bfe943c08f050235d7d68b1da55e63f73b60a57fce"
    );
    // NIST SP 800-38A F.2.5 CBC-AES256.Encrypt, first block.
    let key = Vec::from_hex("603DEB1015CA71BE2B73AEF0857D77811F352C073B6108D72D9810A30914DFF4")
        .expect("hex");
    let iv = Vec::from_hex("000102030405060708090A0B0C0D0E0F").expect("hex");
    let plain = Vec::from_hex("6BC1BEE22E409F96E93D7E117393172A").expect("hex");
    let mut ct = Vec::new();
    RustCrypto
        .cbc_encrypt(BlockCipher::Aes256, &key, &iv, &plain, &mut ct)
        .expect("cbc");
    assert_eq!(hex_upper(&ct), "F58C4C04D6E5F1BA779EABFB5F7BFBD6");
    let mut back = Vec::new();
    RustCrypto
        .cbc_decrypt(BlockCipher::Aes256, &key, &iv, &ct, &mut back)
        .expect("cbc");
    assert_eq!(back, plain);
    // MD5("abc"), SHA-1("abc").
    let mut md5 = [0u8; 16];
    RustCrypto
        .digest(HashAlg::Md5, &[&b"a"[..], &b"bc"[..]], &mut md5)
        .expect("md5");
    assert_eq!(hex::encode(md5), "900150983cd24fb0d6963f7d28e17f72");
    let mut sha1 = [0u8; 20];
    RustCrypto
        .digest(HashAlg::Sha1, &[&b"abc"[..]], &mut sha1)
        .expect("sha1");
    assert_eq!(
        hex::encode(sha1),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
}
