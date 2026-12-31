//
// PBKDF2 derivation
//
use argon2::{
    Argon2,
    password_hash::{self, PasswordHasher, PasswordVerifier, phc},
};
use aws_lc_rs::{digest, hmac};
use data_encoding::{Encoding, HEXLOWER};
use pbkdf2::{Algorithm, Params, Pbkdf2};
use rsa::PrivateKey;

use crate::error::Error;

/// The algorithm of new password hashes. Master passwords which use another one are re-hashed on the next login.
const DEFAULT_PASSWORD_ALGORITHM: Algorithm = Algorithm::Pbkdf2Sha512;
const LEGACY_DIGEST_ALG: Algorithm = Algorithm::Pbkdf2Sha256;
const LEGACY_OUTPUT_LEN: usize = digest::SHA256_OUTPUT_LEN;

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

/// Returns a PHC string: `$<algorithm>$i=<iterations>,l=<length>$<salt>$<hash>`
pub fn hash_password(secret: &[u8], iterations: u32) -> Vec<u8> {
    let params = Params::new(iterations).expect("Iterations can't be below 1000");
    let hash =
        Pbkdf2::new(DEFAULT_PASSWORD_ALGORITHM, params).hash_password_with_salt(secret, &get_random_bytes::<16>());
    hash.expect("Error hashing password").to_string().into_bytes()
}

/// A stored password hash as a PHC value. Only the salt of a legacy hash is separate, it is too long for that.
pub struct PasswordHash {
    phc: phc::PasswordHash,
    legacy_salt: Option<Vec<u8>>,
}

impl PasswordHash {
    pub fn from_phc(phc: &str) -> password_hash::Result<Self> {
        Ok(Self {
            phc: phc::PasswordHash::new(phc)?,
            legacy_salt: None,
        })
    }

    /// Legacy hashes are plain bytes, always shorter than a PHC string. Only they use the other two columns.
    pub fn from_columns(hash: &[u8], legacy_salt: &[u8], legacy_iterations: i32) -> password_hash::Result<Self> {
        if hash.len() != LEGACY_OUTPUT_LEN {
            return Self::from_phc(str::from_utf8(hash).map_err(|_| password_hash::Error::EncodingInvalid)?);
        }
        Ok(Self {
            phc: phc::PasswordHash {
                algorithm: LEGACY_DIGEST_ALG.into(),
                version: None,
                params: Params::new(legacy_iterations.cast_unsigned())?.try_into()?,
                salt: None,
                hash: Some(phc::Output::new(hash)?),
            },
            legacy_salt: Some(legacy_salt.to_vec()),
        })
    }

    fn algorithm(&self) -> &str {
        self.phc.algorithm.as_str()
    }

    /// `None` if the algorithm has no such parameter
    pub fn iterations(&self) -> Option<u32> {
        self.phc.params.get_decimal("i")
    }

    /// True if the hash uses another algorithm than the default or fewer iterations than required
    pub fn needs_rehash(&self, min_iterations: u32) -> bool {
        self.algorithm() != DEFAULT_PASSWORD_ALGORITHM.to_str()
            || self.iterations().is_some_and(|iterations| iterations < min_iterations)
    }

    pub fn verify(&self, secret: &[u8]) -> password_hash::Result<()> {
        if let Some(legacy_salt) = &self.legacy_salt {
            return self.verify_legacy(secret, legacy_salt);
        }
        match self.algorithm() {
            "argon2d" | "argon2i" | "argon2id" => Argon2::default().verify_password(secret, &self.phc),
            "pbkdf2-sha256" | "pbkdf2-sha512" => Pbkdf2::default().verify_password(secret, &self.phc),
            _ => Err(password_hash::Error::Algorithm),
        }
    }

    fn verify_legacy(&self, secret: &[u8], legacy_salt: &[u8]) -> password_hash::Result<()> {
        let mut computed = [0u8; LEGACY_OUTPUT_LEN];
        let pbkdf2 = Pbkdf2::new(LEGACY_DIGEST_ALG, Params::try_from(&self.phc)?);
        pbkdf2.hash_password_into(secret, legacy_salt, &mut computed);
        // The comparison takes constant time
        if self.phc.hash == Some(phc::Output::new(&computed)?) {
            Ok(())
        } else {
            Err(password_hash::Error::PasswordInvalid)
        }
    }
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
    use data_encoding::BASE64;

    use super::*;

    #[test]
    fn password_hashes() {
        let secret = b"r5CFRR+n9NQI8a525FY+0BPR0HGOjVJX0cR1KEMnIOo=";
        let legacy_salt = BASE64
            .decode(b"Hm5QIGbnBZVhUTOKb2yaTbUyYk9cPbXuGhVJg5cfYCSAEw4gE19rH1dHR/DWBMu/W5PiSd+L6+U8pKsTaFN1YA==")
            .unwrap();
        let legacy_hash = BASE64.decode(b"dLjLK8MbYd6fHdquS6F94bkgUu/HrkktN02tHuiLfj4=").unwrap();
        // From Bitwarden's own tests, as a PHC string
        let bitwarden_hash =
            b"$pbkdf2-sha512$i=100000,l=32$eRIe0Rv29QQbJ6p4RZ+9qA$vJNqzVcW+Oh9SeG8HP2tXy5FeAeJbig97ckI5Tae7k8";
        let new_hash = hash_password(secret, 600_000);
        let admin_token = Argon2::default().hash_password_with_salt(secret, b"saltsalt").unwrap().to_string();

        for (hash, algorithm, iterations, needs_rehash) in [
            (PasswordHash::from_columns(&legacy_hash, &legacy_salt, 600_000), "pbkdf2-sha256", Some(600_000), true),
            (PasswordHash::from_columns(&new_hash, b"", 0), DEFAULT_PASSWORD_ALGORITHM.to_str(), Some(600_000), false),
            (PasswordHash::from_columns(bitwarden_hash, b"", 0), "pbkdf2-sha512", Some(100_000), true),
            (PasswordHash::from_phc(&admin_token), "argon2id", None, true),
        ] {
            let hash = hash.unwrap();
            assert_eq!((hash.algorithm(), hash.iterations()), (algorithm, iterations));
            assert_eq!(hash.needs_rehash(600_000), needs_rehash);
            assert!(hash.verify(secret).is_ok());
            assert!(matches!(hash.verify(b"wrong"), Err(password_hash::Error::PasswordInvalid)));
        }

        // An invited user has no password yet
        assert!(PasswordHash::from_columns(b"", &legacy_salt, 600_000).is_err());
        // Damaged: the end of the hash is missing
        let damaged = PasswordHash::from_columns(&bitwarden_hash[..80], b"", 0);
        assert!(damaged.and_then(|hash| hash.verify(secret)).is_err());
        let unknown = PasswordHash::from_columns(b"$unknown$i=600000$c2FsdHNhbHQ$aGFzaGhhc2hoYXNo", b"", 0).unwrap();
        assert!(matches!(unknown.verify(secret), Err(password_hash::Error::Algorithm)));
    }
}
