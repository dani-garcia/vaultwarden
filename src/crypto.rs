//
// PBKDF2 derivation
//
use std::num::NonZeroU32;

use aws_lc_rs::{digest, hmac, pbkdf2};
use data_encoding::{Encoding, HEXLOWER};
use rsa::PrivateKey;

use crate::error::Error;

const DIGEST_ALG: pbkdf2::Algorithm = pbkdf2::PBKDF2_HMAC_SHA256;
const OUTPUT_LEN: usize = digest::SHA256_OUTPUT_LEN;

pub fn install_rustls_crypto_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        rustls::crypto::aws_lc_rs::default_provider()
            .install_default()
            .expect("failed to install rustls aws-lc-rs crypto provider");
    }
}

pub fn rsa_private_key() -> Result<PrivateKey, Error> {
    PrivateKey::new(&mut rand::rngs::SysRng, 2048).map_err(Into::into)
}

pub fn rsa_from_pem(pem: &str) -> Result<PrivateKey, Error> {
    use rsa::{pkcs1::DecodeRsaPrivateKey, pkcs8::DecodePrivateKey};
    // Unlike OpenSSL, the PEM parser rejects whitespace after the END line
    let pem = pem.trim();
    PrivateKey::from_pkcs1_pem(pem).or_else(|_e| PrivateKey::from_pkcs8_pem(pem).map_err(Into::into))
}

pub fn rsa_priv_pem(private_key: &PrivateKey) -> Result<String, Error> {
    use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
    Ok(private_key.to_pkcs1_pem(LineEnding::LF)?.to_string())
}

pub fn rsa_priv_der(private_key: &PrivateKey) -> Result<rsa::pkcs8::SecretDocument, Error> {
    use rsa::pkcs1::EncodeRsaPrivateKey;
    private_key.to_pkcs1_der().map_err(Into::into)
}

#[cfg(feature = "unsafe_test_mode")]
pub fn rsa_pkcs8_der(private_key: &PrivateKey) -> Result<rsa::pkcs8::SecretDocument, Error> {
    use rsa::pkcs8::EncodePrivateKey;
    private_key.to_pkcs8_der().map_err(Into::into)
}

pub fn rsa_pub_pkcs1_der(private_key: &PrivateKey) -> Result<rsa::pkcs8::Document, Error> {
    use rsa::pkcs1::EncodeRsaPublicKey;
    private_key.as_public_key().to_pkcs1_der().map_err(Into::into)
}

pub fn rsa_spki_der(private_key: &PrivateKey) -> Result<rsa::pkcs8::Document, Error> {
    use spki::EncodePublicKey;
    private_key.as_public_key().to_public_key_der().map_err(Into::into)
}

pub fn hash_password(secret: &[u8], salt: &[u8], iterations: u32) -> Vec<u8> {
    let mut out = vec![0u8; OUTPUT_LEN]; // Initialize array with zeros

    let iterations = NonZeroU32::new(iterations).expect("Iterations can't be zero");
    pbkdf2::derive(DIGEST_ALG, iterations, salt, secret, &mut out);

    out
}

pub fn verify_password_hash(secret: &[u8], salt: &[u8], previous: &[u8], iterations: u32) -> bool {
    let iterations = NonZeroU32::new(iterations).expect("Iterations can't be zero");
    pbkdf2::verify(DIGEST_ALG, iterations, salt, secret, previous).is_ok()
}

//
// HMAC
//
pub fn hmac_sign(key: &str, data: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key.as_bytes());
    let signature = hmac::sign(&key, data.as_bytes());

    HEXLOWER.encode(signature.as_ref())
}

//
// Random values
//

/// Return an array holding `N` random bytes.
pub fn get_random_bytes<const N: usize>() -> [u8; N] {
    use aws_lc_rs::rand::{SecureRandom, SystemRandom};

    let mut array = [0; N];
    SystemRandom::new().fill(&mut array).expect("Error generating random values");

    array
}

/// Encode random bytes using the provided function.
pub fn encode_random_bytes<const N: usize>(e: &Encoding) -> String {
    e.encode(&get_random_bytes::<N>())
}

/// Generates a random string over a specified alphabet.
pub fn get_random_string(alphabet: &[u8], num_chars: usize) -> String {
    // Ref: https://rust-lang-nursery.github.io/rust-cookbook/algorithms/randomness.html
    use rand::RngExt;
    let mut rng = rand::rng();

    (0..num_chars)
        .map(|_| {
            let i = rng.random_range(0..alphabet.len());
            char::from(alphabet[i])
        })
        .collect()
}

/// Generates a random numeric string.
pub fn get_random_string_numeric(num_chars: usize) -> String {
    const ALPHABET: &[u8] = b"0123456789";
    get_random_string(ALPHABET, num_chars)
}

/// Generates a random alphanumeric string.
pub fn get_random_string_alphanum(num_chars: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                              abcdefghijklmnopqrstuvwxyz\
                              0123456789";
    get_random_string(ALPHABET, num_chars)
}

pub fn generate_id<const N: usize>() -> String {
    encode_random_bytes::<N>(&HEXLOWER)
}

pub fn generate_send_file_id() -> String {
    // Send File IDs are globally scoped, so make them longer to avoid collisions.
    generate_id::<32>() // 256 bits
}

use crate::db::models::AttachmentId;
pub fn generate_attachment_id() -> AttachmentId {
    // Attachment IDs are scoped to a cipher, so they can be smaller.
    AttachmentId(generate_id::<10>()) // 80 bits
}

/// Generates a numeric token for email-based verifications.
pub fn generate_email_token(token_size: u8) -> String {
    get_random_string_numeric(token_size as usize)
}

/// Generates a personal API key.
/// Upstream uses 30 chars, which is ~178 bits of entropy.
pub fn generate_api_key() -> String {
    get_random_string_alphanum(30)
}

//
// Constant time compare
//
pub fn ct_eq<T: AsRef<[u8]>, U: AsRef<[u8]>>(a: T, b: U) -> bool {
    use subtle::ConstantTimeEq;
    a.as_ref().ct_eq(b.as_ref()).into()
}

//
// SHA256
//
pub fn sha256_hex(data: &[u8]) -> String {
    HEXLOWER.encode(digest::digest(&digest::SHA256, data).as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_pem_with_trailing_whitespace_is_accepted() {
        use rsa::pkcs8::{EncodePrivateKey, LineEnding};

        let key = rsa_private_key().unwrap();
        let pkcs1 = rsa_priv_pem(&key).unwrap();
        let pkcs8 = key.to_pkcs8_pem(LineEnding::LF).unwrap();

        for pem in [pkcs1.as_str(), pkcs8.as_str()] {
            for trailing in ["", "\n", "\r\n", " \n\n"] {
                assert!(rsa_from_pem(&format!("{pem}{trailing}")).unwrap() == key, "trailing {trailing:?}");
            }
        }
    }
}
