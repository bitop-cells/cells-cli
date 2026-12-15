//! HMAC-SHA256 signed short-lived worker join tokens.
//!
//! Wire format: `cells_jt_v1.<base64url_nopad(payload_json)>.<base64url_nopad(hmac_sha256)>`.
//! Verification checks structure, base64url canonicality, strict field validation,
//! expiry window, and constant-time HMAC-SHA256 over `cells_jt_v1.<payload_b64>`.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cells_core::compute::label;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read};

pub const TOKEN_PREFIX: &str = "cells_jt_v1";
pub const MIN_TOKEN_TTL_SECS: u64 = 60;
pub const DEFAULT_TOKEN_TTL_SECS: u64 = 3600;
pub const MAX_TOKEN_TTL_SECS: u64 = 86_400;
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
const MAX_TOKEN_LEN: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JoinToken {
    pub token_id: String,
    pub server_url: String,
    pub region: String,
    pub pool: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub single_use: bool,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedJoinToken {
    pub payload: JoinToken,
    pub encoded: String,
    pub hmac_hex: String,
    pub signing_key_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJoinToken {
    pub payload: JoinToken,
    signing_input: String,
    signature: [u8; 32],
}

pub fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0u8; N];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| format!("cannot read system entropy: {e}"))?;
    Ok(bytes)
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub fn is_lower_hex(s: &str, expected_len: usize) -> bool {
    s.len() == expected_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        key_block[..32].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let outer_digest = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_digest);
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn valid_fingerprint(fp: &str) -> bool {
    fp.strip_prefix("sha256:")
        .is_some_and(|hex| is_lower_hex(hex, 64))
}

pub fn valid_token_id(id: &str) -> bool {
    id.strip_prefix("jt_")
        .is_some_and(|hex| is_lower_hex(hex, 32))
}

impl JoinToken {
    pub fn validate(&self, allow_insecure_local: bool) -> Result<(), String> {
        if !valid_token_id(&self.token_id) {
            return Err("invalid token_id format".into());
        }
        super::validate_server_url(&self.server_url, allow_insecure_local)?;
        if !label(&self.region) {
            return Err("invalid region label in token".into());
        }
        if !label(&self.pool) {
            return Err("invalid pool label in token".into());
        }
        if self.issued_at == 0 || self.expires_at <= self.issued_at {
            return Err("invalid token timestamps".into());
        }
        let ttl = self.expires_at - self.issued_at;
        if !(MIN_TOKEN_TTL_SECS..=MAX_TOKEN_TTL_SECS).contains(&ttl) {
            return Err(format!(
                "token TTL must be between {MIN_TOKEN_TTL_SECS} and {MAX_TOKEN_TTL_SECS} seconds"
            ));
        }
        if !valid_fingerprint(&self.fingerprint) {
            return Err("invalid CA fingerprint format in token".into());
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        json!({
            "token_id": self.token_id,
            "server_url": self.server_url,
            "region": self.region,
            "pool": self.pool,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "single_use": self.single_use,
            "fingerprint": self.fingerprint,
        })
    }

    pub fn sign(
        &self,
        signing_key: &[u8; 32],
        allow_insecure_local: bool,
    ) -> Result<SignedJoinToken, String> {
        self.validate(allow_insecure_local)?;
        let payload_json = serde_json::to_vec(&self.to_json())
            .map_err(|e| format!("cannot serialize token payload: {e}"))?;
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_json);
        let signing_input = format!("{TOKEN_PREFIX}.{payload_b64}");
        let mac = hmac_sha256(signing_key, signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(mac);
        let encoded = format!("{signing_input}.{sig_b64}");
        let parsed = ParsedJoinToken::parse_encoded(&encoded, allow_insecure_local)?;
        parsed.verify_all(signing_key, self.issued_at)?;
        Ok(SignedJoinToken {
            payload: self.clone(),
            encoded,
            hmac_hex: hex_encode(&mac),
            signing_key_b64: URL_SAFE_NO_PAD.encode(signing_key),
        })
    }

    pub fn mint(
        server_url: &str,
        region: &str,
        pool: &str,
        issued_at: u64,
        ttl_secs: u64,
        fingerprint: &str,
    ) -> Result<SignedJoinToken, String> {
        if !(MIN_TOKEN_TTL_SECS..=MAX_TOKEN_TTL_SECS).contains(&ttl_secs) {
            return Err(format!(
                "token TTL must be between {MIN_TOKEN_TTL_SECS} and {MAX_TOKEN_TTL_SECS} seconds"
            ));
        }
        let expires_at = issued_at
            .checked_add(ttl_secs)
            .ok_or_else(|| "token expiry timestamp overflow".to_string())?;
        let id_bytes: [u8; 16] = random_bytes()?;
        let signing_key: [u8; 32] = random_bytes()?;
        let token = Self {
            token_id: format!("jt_{}", hex_encode(&id_bytes)),
            server_url: super::validate_server_url(server_url, false)?,
            region: region.to_owned(),
            pool: pool.to_owned(),
            issued_at,
            expires_at,
            single_use: true,
            fingerprint: fingerprint.to_owned(),
        };
        token.sign(&signing_key, false)
    }

    pub fn from_json_object(
        obj: &Map<String, Value>,
        allow_insecure_local: bool,
    ) -> Result<Self, String> {
        const EXPECTED_KEYS: [&str; 8] = [
            "token_id",
            "server_url",
            "region",
            "pool",
            "issued_at",
            "expires_at",
            "single_use",
            "fingerprint",
        ];
        if obj.len() != EXPECTED_KEYS.len() || !EXPECTED_KEYS.iter().all(|k| obj.contains_key(*k)) {
            return Err("join token payload has unexpected or missing fields".into());
        }
        let get_str = |key: &str| -> Result<String, String> {
            obj.get(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| format!("join token field '{key}' must be a string"))
        };
        let get_u64 = |key: &str| -> Result<u64, String> {
            obj.get(key)
                .and_then(Value::as_u64)
                .ok_or_else(|| format!("join token field '{key}' must be an unsigned integer"))
        };
        let single_use = obj
            .get("single_use")
            .and_then(Value::as_bool)
            .ok_or_else(|| "join token field 'single_use' must be a boolean".to_string())?;

        let token = Self {
            token_id: get_str("token_id")?,
            server_url: get_str("server_url")?,
            region: get_str("region")?,
            pool: get_str("pool")?,
            issued_at: get_u64("issued_at")?,
            expires_at: get_u64("expires_at")?,
            single_use,
            fingerprint: get_str("fingerprint")?,
        };
        token.validate(allow_insecure_local)?;
        Ok(token)
    }
}

impl SignedJoinToken {
    pub fn to_file_json(&self) -> Value {
        json!({
            "schema_version": 1,
            "token_id": self.payload.token_id,
            "server_url": self.payload.server_url,
            "region": self.payload.region,
            "pool": self.payload.pool,
            "issued_at": self.payload.issued_at,
            "expires_at": self.payload.expires_at,
            "single_use": self.payload.single_use,
            "fingerprint": self.payload.fingerprint,
            "signature_alg": "HMAC-SHA256",
            "hmac_sha256": self.hmac_hex,
            "signing_key_b64": self.signing_key_b64,
            "token": self.encoded,
        })
    }
}

impl ParsedJoinToken {
    pub fn parse_encoded(raw: &str, allow_insecure_local: bool) -> Result<Self, String> {
        if raw.is_empty() || raw.len() > MAX_TOKEN_LEN {
            return Err("invalid join token length".into());
        }
        if raw
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err("join token contains whitespace or control characters".into());
        }
        let mut parts = raw.split('.');
        let prefix = parts.next().ok_or("malformed join token")?;
        let payload_b64 = parts.next().ok_or("malformed join token")?;
        let sig_b64 = parts.next().ok_or("malformed join token")?;
        if parts.next().is_some()
            || prefix != TOKEN_PREFIX
            || payload_b64.is_empty()
            || sig_b64.is_empty()
        {
            return Err("malformed join token envelope".into());
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| "invalid base64url in join token payload".to_string())?;
        if URL_SAFE_NO_PAD.encode(&payload_bytes) != payload_b64 {
            return Err("non-canonical base64url in join token payload".into());
        }

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| "invalid base64url in join token signature".to_string())?;
        if sig_bytes.len() != 32 || URL_SAFE_NO_PAD.encode(&sig_bytes) != sig_b64 {
            return Err("invalid join token signature length or encoding".into());
        }
        let mut signature = [0u8; 32];
        signature.copy_from_slice(&sig_bytes);

        let value: Value = serde_json::from_slice(&payload_bytes)
            .map_err(|_| "invalid JSON in join token payload".to_string())?;
        let obj = value
            .as_object()
            .ok_or_else(|| "join token payload must be a JSON object".to_string())?;
        let payload = JoinToken::from_json_object(obj, allow_insecure_local)?;

        Ok(Self {
            payload,
            signing_input: format!("{TOKEN_PREFIX}.{payload_b64}"),
            signature,
        })
    }

    pub fn verify_expiry(&self, now: u64) -> Result<(), String> {
        if now >= self.payload.expires_at {
            return Err("join token expired".into());
        }
        if self.payload.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err("join token issued_at is in the future".into());
        }
        Ok(())
    }

    pub fn verify_hmac(&self, signing_key: &[u8]) -> Result<(), String> {
        let expected = hmac_sha256(signing_key, self.signing_input.as_bytes());
        if !ct_eq(&expected, &self.signature) {
            return Err("join token HMAC verification failed".into());
        }
        Ok(())
    }

    pub fn verify_all(&self, signing_key: &[u8], now: u64) -> Result<(), String> {
        self.verify_hmac(signing_key)?;
        self.verify_expiry(now)
    }
}
