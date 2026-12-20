use hmac::{Hmac, Mac};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const PAYLOAD_LEN: usize = 16;
const TAG_LEN: usize = 8;
const TOKEN_BYTES: usize = PAYLOAD_LEN + TAG_LEN;

/// Compact, signed approval token used as Telegram `callback_data`.
///
/// Layout: `short_id(8) | expires_at(4, BE) | nonce(4) | tag(8)` encoded as
/// 48 hex characters, so the full callback (a 1-byte verb prefix plus the
/// token) stays within Telegram's 64-byte limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    pub short_id: String,
    pub expires_at: u32,
    pub nonce: [u8; 4],
}

impl Token {
    pub fn nonce_hex(&self) -> String {
        hex::encode(self.nonce)
    }
}

pub struct ApprovalManager {
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for ApprovalManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalManager")
            .field("key", &"<redacted>")
            .finish()
    }
}

impl ApprovalManager {
    pub fn new(key: [u8; 32]) -> Self {
        Self {
            key: Zeroizing::new(key),
        }
    }

    pub fn from_key_hex(raw: &str) -> Result<Self, ApprovalError> {
        let bytes = hex::decode(raw.trim()).map_err(|_| ApprovalError::BadKey)?;
        let key: [u8; 32] = bytes.try_into().map_err(|_| ApprovalError::BadKey)?;
        Ok(Self::new(key))
    }

    /// Generate a fresh random key, returned as 64 hex characters.
    pub fn generate_key_hex() -> String {
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        hex::encode(key)
    }

    fn tag(&self, payload: &[u8]) -> [u8; TAG_LEN] {
        let mut mac = HmacSha256::new_from_slice(self.key.as_slice())
            .expect("HMAC accepts keys of any length");
        mac.update(payload);
        let out = mac.finalize().into_bytes();
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&out[..TAG_LEN]);
        tag
    }

    pub fn issue(&self, short_id: &str, expires_at: u32) -> Result<String, ApprovalError> {
        let id = hex::decode(short_id).map_err(|_| ApprovalError::BadShortId)?;
        if id.len() != 8 {
            return Err(ApprovalError::BadShortId);
        }
        let mut nonce = [0u8; 4];
        rand::rng().fill_bytes(&mut nonce);

        let mut payload = [0u8; PAYLOAD_LEN];
        payload[..8].copy_from_slice(&id);
        payload[8..12].copy_from_slice(&expires_at.to_be_bytes());
        payload[12..16].copy_from_slice(&nonce);

        let tag = self.tag(&payload);
        let mut token = [0u8; TOKEN_BYTES];
        token[..PAYLOAD_LEN].copy_from_slice(&payload);
        token[PAYLOAD_LEN..].copy_from_slice(&tag);
        Ok(hex::encode(token))
    }

    pub fn issue_for(&self, action_id: Uuid, expires_at: u32) -> String {
        let short = hex::encode(&action_id.as_bytes()[..8]);
        self.issue(&short, expires_at)
            .expect("uuid-derived short id is always valid")
    }

    pub fn verify(&self, token_hex: &str, now_unix: u32) -> Result<Token, ApprovalError> {
        let raw = hex::decode(token_hex.trim()).map_err(|_| ApprovalError::Malformed)?;
        if raw.len() != TOKEN_BYTES {
            return Err(ApprovalError::Malformed);
        }
        let (payload, tag) = raw.split_at(PAYLOAD_LEN);
        let expected = self.tag(payload);

        if expected.ct_eq(tag).unwrap_u8() != 1 {
            return Err(ApprovalError::BadSignature);
        }

        let mut short = [0u8; 8];
        short.copy_from_slice(&payload[..8]);
        let mut exp = [0u8; 4];
        exp.copy_from_slice(&payload[8..12]);
        let expires_at = u32::from_be_bytes(exp);
        if expires_at <= now_unix {
            return Err(ApprovalError::Expired);
        }
        let mut nonce = [0u8; 4];
        nonce.copy_from_slice(&payload[12..16]);

        Ok(Token {
            short_id: hex::encode(short),
            expires_at,
            nonce,
        })
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ApprovalError {
    #[error("approval key must be 64 hex characters")]
    BadKey,
    #[error("invalid action short id")]
    BadShortId,
    #[error("malformed approval token")]
    Malformed,
    #[error("approval signature does not match")]
    BadSignature,
    #[error("approval token has expired")]
    Expired,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manager() -> ApprovalManager {
        ApprovalManager::new([7u8; 32])
    }

    #[test]
    fn roundtrip_and_callback_size() {
        let m = manager();
        let id = Uuid::new_v4();
        let token = m.issue_for(id, 2_000_000_000);
        assert_eq!(token.len(), 48);
        // verb prefix + token must fit in Telegram's 64-byte callback_data.
        assert!(token.len() < 64);
        let parsed = m.verify(&token, 1_900_000_000).unwrap();
        assert_eq!(parsed.short_id, hex::encode(&id.as_bytes()[..8]));
        assert_eq!(parsed.expires_at, 2_000_000_000);
    }

    #[test]
    fn tampering_is_rejected() {
        let m = manager();
        let token = m.issue_for(Uuid::new_v4(), 2_000_000_000);
        let mut bytes = hex::decode(&token).unwrap();
        bytes[0] ^= 0xff;
        let forged = hex::encode(bytes);
        assert_eq!(
            m.verify(&forged, 1_900_000_000).unwrap_err(),
            ApprovalError::BadSignature
        );
    }

    #[test]
    fn expiry_is_enforced() {
        let m = manager();
        let token = m.issue_for(Uuid::new_v4(), 1_000);
        assert_eq!(m.verify(&token, 1_001).unwrap_err(), ApprovalError::Expired);
    }

    #[test]
    fn wrong_key_is_rejected() {
        let token = manager().issue_for(Uuid::new_v4(), 2_000_000_000);
        let other = ApprovalManager::new([9u8; 32]);
        assert_eq!(
            other.verify(&token, 1_900_000_000).unwrap_err(),
            ApprovalError::BadSignature
        );
    }

    #[test]
    fn key_hex_roundtrip() {
        let hex_key = ApprovalManager::generate_key_hex();
        assert_eq!(hex_key.len(), 64);
        ApprovalManager::from_key_hex(&hex_key).unwrap();
        assert!(ApprovalManager::from_key_hex("zz").is_err());
    }
}
