//! The crypto-provider seam: every cryptographic primitive this crate needs
//! (the O5LOGON password exchange and the wallet readers) is asked of a
//! caller-supplied [`CryptoProvider`]; the crate itself links no cipher, hash,
//! MAC, KDF or RNG.
//!
//! A caller that must run all cryptography inside a particular module (for
//! example a validated FIPS module reached through a host API) implements this
//! trait over that module and passes it to the `*_with` entry points
//! ([`crate::crypto::generate_verifier_with`],
//! [`crate::tls::wallet::parse_ewallet_pem_with`], ...). With the default
//! features off, none of the RustCrypto crates (`aes`, `cbc`, `des`, `md-5`,
//! `pbkdf2`, `hmac`, `sha1`, `sha2`) nor `rand` are in the dependency graph.
//!
//! The pure-Rust RustCrypto implementation is
//! [`crate::crypto::rustcrypto::RustCrypto`], behind the non-default
//! `rustcrypto` cargo feature; the historical provider-less entry points
//! (`generate_verifier`, `parse_ewallet_pem`, ...) exist only with that feature
//! and use it.
//!
//! Every method writes its whole answer or fails: a provider must never return
//! `Ok` with a partially written or truncated output. The crate does all
//! protocol shaping itself (padding, salts, hex forms, truncation), so a
//! provider only ever sees whole, raw primitive operations.

use std::borrow::Cow;

/// A hash function, as a digest, an HMAC or a PBKDF2 PRF.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum HashAlg {
    /// SHA-1 (11g verifier hash, PBKDF2-HMAC-SHA1 wallets, PKCS#12 KDF, SSO HMAC).
    Sha1,
    /// SHA-256 (PBKDF2-HMAC-SHA256 wallets).
    Sha256,
    /// SHA-512 (12c verifier hash and PBKDF2-HMAC-SHA512).
    Sha512,
    /// MD5, digest only (the 11g combo key). A provider refuses HMAC/PBKDF2 over it.
    Md5,
}

impl HashAlg {
    /// The digest (and HMAC) output length in bytes.
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            HashAlg::Sha1 => 20,
            HashAlg::Sha256 => 32,
            HashAlg::Sha512 => 64,
            HashAlg::Md5 => 16,
        }
    }
}

/// A block cipher used in raw (unpadded) CBC mode.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
#[non_exhaustive]
pub enum BlockCipher {
    /// AES with a 16-byte key (`cwallet.sso` password block, PBES2 wallets).
    Aes128,
    /// AES with a 24-byte key (PBES2 wallets).
    Aes192,
    /// AES with a 32-byte key (O5LOGON, PBES2 wallets).
    Aes256,
    /// Three-key triple DES, EDE (PKCS#12 `pbeWithSHAAnd3-KeyTripleDES-CBC` wallets).
    TdesEde3,
}

impl BlockCipher {
    /// The exact key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            BlockCipher::Aes128 => 16,
            BlockCipher::Aes192 => 24,
            BlockCipher::Aes256 => 32,
            BlockCipher::TdesEde3 => 24,
        }
    }

    /// The block (and IV) length in bytes.
    #[must_use]
    pub const fn block_len(self) -> usize {
        match self {
            BlockCipher::TdesEde3 => 8,
            _ => 16,
        }
    }

    /// The AES variant for a key of `len` bytes.
    #[must_use]
    pub const fn aes_for_key_len(len: usize) -> Option<BlockCipher> {
        match len {
            16 => Some(BlockCipher::Aes128),
            24 => Some(BlockCipher::Aes192),
            32 => Some(BlockCipher::Aes256),
            _ => None,
        }
    }
}

/// Why a provider could not answer.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// The request was malformed for this primitive (a key, IV, output or input
    /// length the primitive does not define). A caller bug or hostile input.
    #[error("invalid crypto request: {0}")]
    Invalid(Cow<'static, str>),
    /// The provider refuses this algorithm or parameter (policy, e.g. a FIPS
    /// module refusing MD5, or a host that does not offer the algorithm). The
    /// text is the provider's own and is surfaced to the caller unchanged.
    #[error("{0}")]
    Unsupported(Cow<'static, str>),
    /// The provider failed (RNG failure, self-test failure, host fault).
    #[error("crypto provider failure: {0}")]
    Failed(Cow<'static, str>),
}

/// The cryptographic primitives this crate asks of its caller.
///
/// Object safe: the crate takes `&dyn CryptoProvider` everywhere.
pub trait CryptoProvider {
    /// `out = H(parts[0] || parts[1] || ...)`. `out.len()` is exactly
    /// `alg.output_len()`.
    ///
    /// # Errors
    /// [`CryptoError`] when the provider cannot or will not compute it.
    fn digest(&self, alg: HashAlg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError>;

    /// `out = HMAC-H(key, parts[0] || parts[1] || ...)`. `out.len()` is exactly
    /// `alg.output_len()`. Never called with [`HashAlg::Md5`].
    ///
    /// # Errors
    /// [`CryptoError`] when the provider cannot or will not compute it.
    fn hmac(
        &self,
        alg: HashAlg,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// PBKDF2 (RFC 8018) with HMAC-`alg` as PRF: fills all of `out` (any length
    /// from 1 byte; O5LOGON asks SHA-512 for 64, 32 or 24 bytes, wallets ask
    /// SHA-1/SHA-256 for 16, 24 or 32). `iterations` is at least 1.
    ///
    /// # Errors
    /// [`CryptoError`] when the provider cannot or will not compute it.
    fn pbkdf2_hmac(
        &self,
        alg: HashAlg,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// Raw CBC encryption, no padding: `data.len()` is a whole number of
    /// blocks, `key.len() == cipher.key_len()`, `iv.len() == cipher.block_len()`.
    /// Appends exactly `data.len()` ciphertext bytes to `out`.
    ///
    /// # Errors
    /// [`CryptoError`] when the provider cannot or will not compute it.
    fn cbc_encrypt(
        &self,
        cipher: BlockCipher,
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError>;

    /// Raw CBC decryption, no padding removal (the caller unpads): same
    /// shapes as [`CryptoProvider::cbc_encrypt`]. Appends exactly `data.len()`
    /// plaintext bytes to `out`.
    ///
    /// # Errors
    /// [`CryptoError`] when the provider cannot or will not compute it.
    fn cbc_decrypt(
        &self,
        cipher: BlockCipher,
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError>;

    /// Fills `out` (1 or more bytes; never called with an empty buffer) from a
    /// cryptographically secure RNG.
    ///
    /// # Errors
    /// [`CryptoError`] when the provider cannot produce random bytes. A
    /// provider must never answer `Ok` with predictable bytes.
    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError>;
}

impl<P: CryptoProvider + ?Sized> CryptoProvider for &P {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        (**self).digest(alg, parts, out)
    }
    fn hmac(
        &self,
        alg: HashAlg,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        (**self).hmac(alg, key, parts, out)
    }
    fn pbkdf2_hmac(
        &self,
        alg: HashAlg,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        (**self).pbkdf2_hmac(alg, password, salt, iterations, out)
    }
    fn cbc_encrypt(
        &self,
        cipher: BlockCipher,
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        (**self).cbc_encrypt(cipher, key, iv, data, out)
    }
    fn cbc_decrypt(
        &self,
        cipher: BlockCipher,
        key: &[u8],
        iv: &[u8],
        data: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        (**self).cbc_decrypt(cipher, key, iv, data, out)
    }
    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        (**self).fill_random(out)
    }
}

/// The shape checks every CBC call shares; providers may call it first.
///
/// # Errors
/// [`CryptoError::Invalid`] on a wrong key or IV length, or data that is not a
/// whole number of blocks.
pub fn check_cbc_shape(
    cipher: BlockCipher,
    key: &[u8],
    iv: &[u8],
    data: &[u8],
) -> Result<(), CryptoError> {
    if key.len() != cipher.key_len() {
        return Err(CryptoError::Invalid(Cow::Borrowed("CBC key length")));
    }
    if iv.len() != cipher.block_len() {
        return Err(CryptoError::Invalid(Cow::Borrowed("CBC IV length")));
    }
    if !data.len().is_multiple_of(cipher.block_len()) {
        return Err(CryptoError::Invalid(Cow::Borrowed(
            "CBC data is not a whole number of blocks",
        )));
    }
    Ok(())
}

/// TEST ONLY: a provider that must never be asked anything; a test that
/// passes it proves its path refuses before any cryptography runs.
#[cfg(test)]
pub(crate) struct Unreachable;

#[cfg(test)]
impl CryptoProvider for Unreachable {
    fn digest(&self, alg: HashAlg, _: &[&[u8]], _: &mut [u8]) -> Result<(), CryptoError> {
        panic!("unexpected digest {alg:?}")
    }
    fn hmac(&self, alg: HashAlg, _: &[u8], _: &[&[u8]], _: &mut [u8]) -> Result<(), CryptoError> {
        panic!("unexpected hmac {alg:?}")
    }
    fn pbkdf2_hmac(
        &self,
        alg: HashAlg,
        _: &[u8],
        _: &[u8],
        _: u32,
        _: &mut [u8],
    ) -> Result<(), CryptoError> {
        panic!("unexpected pbkdf2 {alg:?}")
    }
    fn cbc_encrypt(
        &self,
        cipher: BlockCipher,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        panic!("unexpected cbc encrypt {cipher:?}")
    }
    fn cbc_decrypt(
        &self,
        cipher: BlockCipher,
        _: &[u8],
        _: &[u8],
        _: &[u8],
        _: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        panic!("unexpected cbc decrypt {cipher:?}")
    }
    fn fill_random(&self, _: &mut [u8]) -> Result<(), CryptoError> {
        panic!("unexpected random")
    }
}
