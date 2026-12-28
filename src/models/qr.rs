//! Optional encrypted copy for an administrator to pair another device.
//! Authentication still uses the digest alone. The key stays outside the DB.
use super::DbError;
use aes_gcm::{
    aead::{Aead, AeadCore, OsRng, Payload},
    Aes256Gcm, KeyInit, Nonce,
};

pub struct QrKey(Aes256Gcm);

impl QrKey {
    pub fn from_env() -> Result<Option<Self>, DbError> {
        let Some(path) = std::env::var_os("QR_KEY_FILE") else {
            return Ok(None);
        };
        let key = std::fs::read(path)?;
        Ok(Some(Self(Aes256Gcm::new_from_slice(&key).map_err(
            |_| "QR_KEY_FILE must contain 32 random bytes",
        )?)))
    }

    pub fn seal(&self, id: &str, token: &str) -> Result<Vec<u8>, DbError> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let mut bytes = nonce.to_vec();
        let data = Payload {
            msg: token.as_bytes(),
            aad: id.as_bytes(),
        };
        bytes.extend(
            self.0
                .encrypt(&nonce, data)
                .map_err(|_| "Could not protect pairing code")?,
        );
        Ok(bytes)
    }

    pub fn open(&self, id: &str, bytes: &[u8]) -> Option<String> {
        let (prefix, ciphertext) = bytes.split_at_checked(12)?;
        let nonce = Nonce::from(<[u8; 12]>::try_from(prefix).ok()?);
        let data = Payload {
            msg: ciphertext,
            aad: id.as_bytes(),
        };
        String::from_utf8(self.0.decrypt(&nonce, data).ok()?).ok()
    }

    #[cfg(test)]
    pub fn temporary() -> Self {
        Self(Aes256Gcm::new(&Aes256Gcm::generate_key(&mut OsRng)))
    }
}
