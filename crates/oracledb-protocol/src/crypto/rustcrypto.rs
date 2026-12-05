//! The pure-Rust RustCrypto [`CryptoProvider`] (feature `rustcrypto`, off by
//! default). This is the crypto this crate always ran before the provider seam
//! existed: the same crates, the same primitives, so its output is
//! byte-identical to the pre-seam implementation.

use std::borrow::Cow;

use hmac::{Hmac, Mac};
use md5::Md5;
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use super::provider::{check_cbc_shape, BlockCipher, CryptoError, CryptoProvider, HashAlg};

/// RustCrypto (`aes`, `cbc`, `des`, `md-5`, `pbkdf2`, `hmac`, `sha1`, `sha2`)
/// plus `rand`'s `OsRng`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RustCrypto;

fn invalid(msg: &'static str) -> CryptoError {
    CryptoError::Invalid(Cow::Borrowed(msg))
}

fn out_len(alg: HashAlg, out: &[u8]) -> Result<(), CryptoError> {
    if out.len() == alg.output_len() {
        Ok(())
    } else {
        Err(invalid("digest output length"))
    }
}

fn digest_parts<D: Digest>(parts: &[&[u8]], out: &mut [u8]) {
    let mut hasher = D::new();
    for part in parts {
        hasher.update(part);
    }
    out.copy_from_slice(&hasher.finalize());
}

macro_rules! hmac_parts {
    ($d:ty, $key:expr, $parts:expr, $out:expr) => {{
        let mut mac =
            <Hmac<$d> as Mac>::new_from_slice($key).map_err(|_| invalid("HMAC key length"))?;
        for part in $parts {
            mac.update(part);
        }
        $out.copy_from_slice(&mac.finalize().into_bytes());
        Ok(())
    }};
}

macro_rules! cbc_encrypt_with {
    ($c:ty, $key:expr, $iv:expr, $buf:expr) => {{
        use cbc::cipher::{block_padding::NoPadding, BlockEncryptMut, KeyIvInit};
        let len = $buf.len();
        cbc::Encryptor::<$c>::new_from_slices($key, $iv)
            .map_err(|_| invalid("CBC key or IV length"))?
            .encrypt_padded_mut::<NoPadding>($buf, len)
            .map(|_| ())
            .map_err(|_| invalid("CBC data is not a whole number of blocks"))
    }};
}

macro_rules! cbc_decrypt_with {
    ($c:ty, $key:expr, $iv:expr, $buf:expr) => {{
        use cbc::cipher::{block_padding::NoPadding, BlockDecryptMut, KeyIvInit};
        cbc::Decryptor::<$c>::new_from_slices($key, $iv)
            .map_err(|_| invalid("CBC key or IV length"))?
            .decrypt_padded_mut::<NoPadding>($buf)
            .map(|_| ())
            .map_err(|_| invalid("CBC data is not a whole number of blocks"))
    }};
}

impl CryptoProvider for RustCrypto {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]], out: &mut [u8]) -> Result<(), CryptoError> {
        out_len(alg, out)?;
        match alg {
            HashAlg::Sha1 => digest_parts::<Sha1>(parts, out),
            HashAlg::Sha256 => digest_parts::<Sha256>(parts, out),
            HashAlg::Sha512 => digest_parts::<Sha512>(parts, out),
            HashAlg::Md5 => digest_parts::<Md5>(parts, out),
        }
        Ok(())
    }

    fn hmac(
        &self,
        alg: HashAlg,
        key: &[u8],
        parts: &[&[u8]],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        out_len(alg, out)?;
        match alg {
            HashAlg::Sha1 => hmac_parts!(Sha1, key, parts, out),
            HashAlg::Sha256 => hmac_parts!(Sha256, key, parts, out),
            HashAlg::Sha512 => hmac_parts!(Sha512, key, parts, out),
            HashAlg::Md5 => Err(invalid("HMAC over MD5 is not offered")),
        }
    }

    fn pbkdf2_hmac(
        &self,
        alg: HashAlg,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        if out.is_empty() || iterations == 0 {
            return Err(invalid("PBKDF2 output length or iteration count"));
        }
        match alg {
            HashAlg::Sha1 => pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, iterations, out),
            HashAlg::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, out),
            HashAlg::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iterations, out),
            HashAlg::Md5 => return Err(invalid("PBKDF2 over MD5 is not offered")),
        }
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
        check_cbc_shape(cipher, key, iv, data)?;
        let mut buf = data.to_vec();
        match cipher {
            BlockCipher::Aes128 => cbc_encrypt_with!(aes::Aes128, key, iv, &mut buf),
            BlockCipher::Aes192 => cbc_encrypt_with!(aes::Aes192, key, iv, &mut buf),
            BlockCipher::Aes256 => cbc_encrypt_with!(aes::Aes256, key, iv, &mut buf),
            BlockCipher::TdesEde3 => cbc_encrypt_with!(des::TdesEde3, key, iv, &mut buf),
        }?;
        out.extend_from_slice(&buf);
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
        check_cbc_shape(cipher, key, iv, data)?;
        let mut buf = data.to_vec();
        match cipher {
            BlockCipher::Aes128 => cbc_decrypt_with!(aes::Aes128, key, iv, &mut buf),
            BlockCipher::Aes192 => cbc_decrypt_with!(aes::Aes192, key, iv, &mut buf),
            BlockCipher::Aes256 => cbc_decrypt_with!(aes::Aes256, key, iv, &mut buf),
            BlockCipher::TdesEde3 => cbc_decrypt_with!(des::TdesEde3, key, iv, &mut buf),
        }?;
        out.extend_from_slice(&buf);
        Ok(())
    }

    fn fill_random(&self, out: &mut [u8]) -> Result<(), CryptoError> {
        rand::rngs::OsRng
            .try_fill_bytes(out)
            .map_err(|_| CryptoError::Failed(Cow::Borrowed("OS RNG")))
    }
}
