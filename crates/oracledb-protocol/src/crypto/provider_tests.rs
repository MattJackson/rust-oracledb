//! Provider injection, with no crypto crate at all (these tests build without
//! the `rustcrypto` feature): a recording stand-in proves the O5LOGON exchange
//! asks the injected provider for every primitive, in order and with the exact
//! shapes, and that a provider's refusal reaches the caller unchanged.
//!
//! The stand-in's "primitives" are deliberately not cryptography (a reversible
//! XOR for CBC, fixed fills elsewhere); the golden vectors over real crypto
//! live in `rustcrypto_tests`.

use std::borrow::Cow;
use std::cell::RefCell;

use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
enum Call {
    Digest {
        alg: HashAlg,
        input: Vec<u8>,
        out_len: usize,
    },
    Hmac,
    Pbkdf2 {
        alg: HashAlg,
        password: Vec<u8>,
        salt: Vec<u8>,
        iterations: u32,
        out_len: usize,
    },
    Encrypt {
        cipher: BlockCipher,
        key: Vec<u8>,
        iv: Vec<u8>,
        data: Vec<u8>,
    },
    Decrypt {
        cipher: BlockCipher,
        key: Vec<u8>,
        iv: Vec<u8>,
        data: Vec<u8>,
    },
    Random(usize),
}

#[derive(Default)]
struct Recorder {
    calls: RefCell<Vec<Call>>,
    /// When set, every MD5 digest is refused with this text.
    refuse_md5: Option<&'static str>,
    /// When set, PBKDF2 is refused with this text.
    refuse_pbkdf2: Option<&'static str>,
}

fn xor(key: &[u8], data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ key[i % key.len()])
        .collect()
}

impl CryptoProvider for Recorder {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        self.calls.borrow_mut().push(Call::Digest {
            alg,
            input: parts.concat(),
            out_len: out.len(),
        });
        if alg == HashAlg::Md5 {
            if let Some(text) = self.refuse_md5 {
                return Err(CryptoError::Unsupported(Cow::Borrowed(text)));
            }
        }
        out.fill(0x11);
        Ok(())
    }
    fn hmac(
        &self,
        _alg: HashAlg,
        _key: &[u8],
        _parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.calls.borrow_mut().push(Call::Hmac);
        out.fill(0x22);
        Ok(())
    }
    fn pbkdf2_hmac(
        &self,
        alg: HashAlg,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        self.calls.borrow_mut().push(Call::Pbkdf2 {
            alg,
            password: password.to_vec(),
            salt: salt.to_vec(),
            iterations,
            out_len: out.len(),
        });
        if let Some(text) = self.refuse_pbkdf2 {
            return Err(CryptoError::Unsupported(Cow::Borrowed(text)));
        }
        out.fill(0x33);
        Ok(())
    }
    fn cbc_encrypt(
        &self,
        cipher: BlockCipher,
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        self.calls.borrow_mut().push(Call::Encrypt {
            cipher,
            key: key.to_vec(),
            iv: iv.to_vec(),
            data: data.to_vec(),
        });
        out.extend_from_slice(&xor(key, data));
        Ok(())
    }
    fn cbc_decrypt(
        &self,
        cipher: BlockCipher,
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        self.calls.borrow_mut().push(Call::Decrypt {
            cipher,
            key: key.to_vec(),
            iv: iv.to_vec(),
            data: data.to_vec(),
        });
        out.extend_from_slice(&xor(key, data));
        Ok(())
    }
    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        assert!(!out.is_empty(), "the provider is never asked for 0 bytes");
        self.calls.borrow_mut().push(Call::Random(out.len()));
        out.fill(0xAB);
        Ok(())
    }
}

fn session_12c() -> std::collections::BTreeMap<String, String> {
    let sesskey = "5A".repeat(32);
    [
        ("AUTH_VFR_DATA", "000102030405060708090A0B0C0D0E0F"),
        ("AUTH_PBKDF2_VGEN_COUNT", "4096"),
        ("AUTH_SESSKEY", sesskey.as_str()),
        ("AUTH_PBKDF2_CSK_SALT", "F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF"),
        ("AUTH_PBKDF2_SDER_COUNT", "3"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn padded(mut data: Vec<u8>) -> Vec<u8> {
    let pad = 16 - data.len() % 16;
    data.extend(std::iter::repeat_n(pad as u8, pad));
    data
}

#[test]
fn the_12c_exchange_asks_the_injected_provider_for_every_primitive_in_order() {
    let recorder = Recorder::default();
    let password = b"pw";
    let session = session_12c();
    let encrypted = generate_verifier_with(&recorder, password, &session, TNS_VERIFIER_TYPE_12C)
        .expect("exchange over the stand-in");

    let vfr = Vec::from_hex("000102030405060708090A0B0C0D0E0F").expect("hex");
    let mut speedy_salt_label = vfr.clone();
    speedy_salt_label.extend_from_slice(b"AUTH_PBKDF2_SPEEDY_KEY");
    let password_key = vec![0x33u8; 64];
    let password_hash = vec![0x11u8; 32];
    let server_key = vec![0x5Au8; 32];
    let part_a = xor(&password_hash, &server_key);
    let part_b = vec![0xABu8; 32];
    let mut temp = part_b.clone();
    temp.extend_from_slice(&part_a);
    let combo = vec![0x33u8; 32];
    let mut speedy_plain = vec![0xABu8; 16];
    speedy_plain.extend_from_slice(&password_key);
    let mut password_plain = vec![0xABu8; 16];
    password_plain.extend_from_slice(password);
    let zero_iv = vec![0u8; 16];

    let mut hash_input = password_key.clone();
    hash_input.extend_from_slice(&vfr);
    let expected = vec![
        Call::Pbkdf2 {
            alg: HashAlg::Sha512,
            password: password.to_vec(),
            salt: speedy_salt_label,
            iterations: 4096,
            out_len: 64,
        },
        Call::Digest {
            alg: HashAlg::Sha512,
            input: hash_input,
            out_len: 64,
        },
        Call::Decrypt {
            cipher: BlockCipher::Aes256,
            key: password_hash.clone(),
            iv: zero_iv.clone(),
            data: server_key,
        },
        Call::Random(32),
        Call::Encrypt {
            cipher: BlockCipher::Aes256,
            key: password_hash.clone(),
            iv: zero_iv.clone(),
            data: padded(part_b.clone()),
        },
        Call::Pbkdf2 {
            alg: HashAlg::Sha512,
            password: hex::encode_upper(&temp).into_bytes(),
            salt: Vec::from_hex("F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF").expect("hex"),
            iterations: 3,
            out_len: 32,
        },
        Call::Random(16),
        Call::Encrypt {
            cipher: BlockCipher::Aes256,
            key: combo.clone(),
            iv: zero_iv.clone(),
            data: padded(speedy_plain.clone()),
        },
        Call::Random(16),
        Call::Encrypt {
            cipher: BlockCipher::Aes256,
            key: combo.clone(),
            iv: zero_iv,
            data: padded(password_plain.clone()),
        },
    ];
    assert_eq!(*recorder.calls.borrow(), expected);

    // The outputs are the provider's bytes, shaped by the crate alone.
    let client_key = xor(&password_hash, &padded(part_b));
    assert_eq!(encrypted.session_key, hex::encode_upper(&client_key[..32]));
    assert_eq!(encrypted.combo_key, combo);
    let speedy = xor(&combo, &padded(speedy_plain));
    assert_eq!(
        encrypted.speedy_key.as_deref(),
        Some(&hex::encode_upper(&speedy)[..160])
    );
    assert_eq!(
        encrypted.password,
        hex::encode_upper(xor(&combo, &padded(password_plain)))
    );
}

#[test]
fn a_provider_refusal_reaches_the_caller_with_its_own_text() {
    let recorder = Recorder {
        refuse_pbkdf2: Some("[test.refused] no PBKDF2 here"),
        ..Recorder::default()
    };
    let err = generate_verifier_with(&recorder, b"pw", &session_12c(), TNS_VERIFIER_TYPE_12C)
        .expect_err("a refused primitive fails the exchange");
    assert!(
        matches!(&err, ProtocolError::Crypto(CryptoError::Unsupported(text)) if text == "[test.refused] no PBKDF2 here"),
        "got {err:?}"
    );
    assert_eq!(err.to_string(), "[test.refused] no PBKDF2 here");
    // Nothing after the refused step was asked.
    assert_eq!(recorder.calls.borrow().len(), 1);
}

#[test]
fn the_48_byte_session_key_path_asks_for_md5_and_a_refusal_stops_it() {
    // A 48-byte AUTH_SESSKEY takes the MD5 combo-key branch; the 12c hash keys
    // AES-256, so the branch is reachable with the 12c verifier.
    let mut session = session_12c();
    session.insert("AUTH_SESSKEY".to_string(), "5A".repeat(48));
    let recorder = Recorder {
        refuse_md5: Some("[test.fips] MD5 is refused"),
        ..Recorder::default()
    };
    let err = generate_verifier_with(&recorder, b"pw", &session, TNS_VERIFIER_TYPE_12C)
        .expect_err("a refused MD5 fails the exchange");
    assert_eq!(err.to_string(), "[test.fips] MD5 is refused");
    assert!(recorder.calls.borrow().iter().any(|c| matches!(
        c,
        Call::Digest {
            alg: HashAlg::Md5,
            ..
        }
    )));
}

#[test]
fn the_11g_hash_is_not_an_aes_256_key() {
    // Pre-seam behaviour kept: the 11g path derives a 24-byte key, which the
    // AES-256 step refuses (InvalidAesKey) before the provider sees it.
    let recorder = Recorder::default();
    let mut session = session_12c();
    session.insert("AUTH_SESSKEY".to_string(), "5A".repeat(32));
    let err = generate_verifier_with(
        &recorder,
        b"pw",
        &session,
        crate::thin::TNS_VERIFIER_TYPE_11G_2,
    )
    .expect_err("11g keys are 24 bytes");
    assert!(matches!(err, ProtocolError::InvalidAesKey), "got {err:?}");
    assert_eq!(
        *recorder.calls.borrow(),
        vec![Call::Digest {
            alg: HashAlg::Sha1,
            input: [
                b"pw".as_slice(),
                Vec::from_hex("000102030405060708090A0B0C0D0E0F")
                    .expect("hex")
                    .as_slice(),
            ]
            .concat(),
            out_len: 20,
        }]
    );
}

#[test]
fn change_pair_and_server_proof_go_through_the_provider() {
    let recorder = Recorder::default();
    let combo = [0x42u8; 32];
    let (old, new) =
        encrypt_change_password_pair_with(&recorder, &combo, b"old", b"new").expect("change pair");
    let mut old_plain = vec![0xABu8; 16];
    old_plain.extend_from_slice(b"old");
    let mut new_plain = vec![0xABu8; 16];
    new_plain.extend_from_slice(b"new");
    assert_eq!(old, hex::encode_upper(xor(&combo, &padded(old_plain))));
    assert_eq!(new, hex::encode_upper(xor(&combo, &padded(new_plain))));
    assert_eq!(recorder.calls.borrow()[0], Call::Random(16));
    assert_eq!(recorder.calls.borrow().len(), 3);

    let mut plain = vec![0u8; 16];
    plain.extend_from_slice(b"SERVER_TO_CLIENT");
    let mut session = std::collections::BTreeMap::new();
    session.insert(
        "AUTH_SVR_RESPONSE".to_string(),
        hex::encode_upper(xor(&combo, &plain)),
    );
    verify_server_response_with(&recorder, &combo, &session).expect("proof over the stand-in");
    session.insert(
        "AUTH_SVR_RESPONSE".to_string(),
        hex::encode_upper(xor(&[0x43u8; 32], &plain)),
    );
    assert!(matches!(
        verify_server_response_with(&recorder, &combo, &session),
        Err(ProtocolError::InvalidServerResponse)
    ));
}

#[test]
fn an_empty_session_key_never_asks_for_zero_random_bytes() {
    let recorder = Recorder::default();
    let mut session = session_12c();
    session.insert("AUTH_SESSKEY".to_string(), String::new());
    let err = generate_verifier_with(&recorder, b"pw", &session, TNS_VERIFIER_TYPE_12C)
        .expect_err("an empty session key is too short");
    assert!(
        matches!(err, ProtocolError::TtcDecode("session key too short")),
        "got {err:?}"
    );
    assert!(!recorder
        .calls
        .borrow()
        .iter()
        .any(|c| matches!(c, Call::Random(0))));
}
