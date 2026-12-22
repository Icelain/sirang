//! HS256 JWT verification and signing for stateless SaaS tunnel registration.
//!
//! Uses `aws-lc-rs` constant-time HMAC-SHA256 verification and `base64` URL-safe
//! decoding (no padding) so a SaaS control plane can issue short-lived registration
//! tokens without syncing static YAML files to edge nodes.

use aws_lc_rs::hmac;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const CLOCK_SKEW_LEEWAY_SECS: u64 = 5;
const MAX_JWT_LEN: usize = 16 * 1024;
const MAX_JWT_HOSTS: usize = 64;

#[derive(Debug, Deserialize, Serialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    typ: Option<String>,
}

/// Claims carried inside a sirang registration JWT.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtClaims {
    /// Subject / tenant identifier (optional, for logging/auditing).
    #[serde(default)]
    pub sub: Option<String>,
    /// Tunnel group this token authorizes registration for.
    pub group: String,
    /// Optional hostnames to dynamically bind to `group` if not statically configured.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Expiration time (Unix timestamp in seconds, required).
    pub exp: u64,
    /// Not-before time (Unix timestamp in seconds, optional).
    #[serde(default)]
    pub nbf: Option<u64>,
    /// Issued-at time (Unix timestamp in seconds, optional).
    #[serde(default)]
    pub iat: Option<u64>,
}

/// Precomputed HS256 JWT verifier.
#[derive(Clone)]
pub struct JwtVerifier {
    key: Arc<hmac::Key>,
}

impl JwtVerifier {
    /// Create a new HS256 verifier from a shared secret.
    pub fn new_hs256(secret: &[u8]) -> Self {
        Self {
            key: Arc::new(hmac::Key::new(hmac::HMAC_SHA256, secret)),
        }
    }

    /// Verify a compact JWS (`header.payload.signature`) using HS256 and validate
    /// `exp`, optional `nbf`, and structural claim bounds.
    pub fn verify(&self, token: &str) -> Result<JwtClaims, String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.verify_at(token, now)
    }

    pub fn verify_at(&self, token: &str, now_secs: u64) -> Result<JwtClaims, String> {
        let token = token.trim();
        if token.is_empty() || token.len() > MAX_JWT_LEN {
            return Err("invalid jwt length".into());
        }

        let mut parts = token.split('.');
        let header_b64 = parts.next().ok_or("malformed jwt")?;
        let payload_b64 = parts.next().ok_or("malformed jwt")?;
        let sig_b64 = parts.next().ok_or("malformed jwt")?;
        if parts.next().is_some() {
            return Err("malformed jwt".into());
        }

        let header_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header_b64)
            .map_err(|_| "invalid jwt header encoding")?;
        let header: JwtHeader =
            serde_json::from_slice(&header_bytes).map_err(|_| "invalid jwt header json")?;
        if header.alg != "HS256" {
            return Err(format!("unsupported jwt alg {:?}", header.alg));
        }

        let sig_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|_| "invalid jwt signature encoding")?;
        let signing_input_len = header_b64.len() + 1 + payload_b64.len();
        let signing_input = &token.as_bytes()[..signing_input_len];
        hmac::verify(&self.key, signing_input, &sig_bytes)
            .map_err(|_| "invalid jwt signature".to_string())?;

        let payload_bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| "invalid jwt payload encoding")?;
        let claims: JwtClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| "invalid jwt payload json")?;

        if now_secs > claims.exp.saturating_add(CLOCK_SKEW_LEEWAY_SECS) {
            return Err("jwt expired".into());
        }
        if let Some(nbf) = claims.nbf {
            if now_secs.saturating_add(CLOCK_SKEW_LEEWAY_SECS) < nbf {
                return Err("jwt not yet valid".into());
            }
        }

        if claims.group.is_empty()
            || claims.group.len() > 128
            || claims.group.bytes().any(|b| b <= b' ' || b == 0x7f)
        {
            return Err("invalid jwt group claim".into());
        }
        if claims.hosts.len() > MAX_JWT_HOSTS {
            return Err("too many hosts in jwt".into());
        }
        for host in &claims.hosts {
            if host.is_empty()
                || host.len() > 253
                || host.bytes().any(|b| b <= b' ' || b == 0x7f)
            {
                return Err(format!("invalid host claim {host:?}"));
            }
        }

        Ok(claims)
    }
}

/// Sign `claims` as a compact HS256 JWT (useful for control-plane integration and tests).
pub fn sign_hs256(secret: &[u8], claims: &JwtClaims) -> Result<String, String> {
    let header = JwtHeader {
        alg: "HS256".into(),
        typ: Some("JWT".into()),
    };
    let header_json = serde_json::to_vec(&header).map_err(|e| e.to_string())?;
    let payload_json = serde_json::to_vec(claims).map_err(|e| e.to_string())?;

    let b64 = &base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let signing_input = format!("{}.{}", b64.encode(&header_json), b64.encode(&payload_json));

    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, signing_input.as_bytes());
    Ok(format!("{signing_input}.{}", b64.encode(tag.as_ref())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_sign_and_verify_roundtrip() {
        let secret = b"super-secret-signing-key";
        let claims = JwtClaims {
            sub: Some("tenant-42".into()),
            group: "app-42".into(),
            hosts: vec!["app-42.example.com".into()],
            exp: 2_000_000_000,
            nbf: Some(1_000_000_000),
            iat: Some(1_500_000_000),
        };
        let token = sign_hs256(secret, &claims).unwrap();
        let verifier = JwtVerifier::new_hs256(secret);
        let verified = verifier.verify_at(&token, 1_700_000_000).unwrap();
        assert_eq!(verified, claims);
    }

    #[test]
    fn jwt_rejects_bad_signature_expired_and_alg_none() {
        let secret = b"correct-secret";
        let claims = JwtClaims {
            sub: None,
            group: "demo".into(),
            hosts: vec![],
            exp: 1000,
            nbf: Some(500),
            iat: None,
        };
        let token = sign_hs256(secret, &claims).unwrap();

        let wrong_verifier = JwtVerifier::new_hs256(b"wrong-secret");
        assert!(wrong_verifier.verify_at(&token, 700).is_err());

        let verifier = JwtVerifier::new_hs256(secret);
        assert!(verifier.verify_at(&token, 1010).is_err()); // expired
        assert!(verifier.verify_at(&token, 400).is_err()); // not yet valid

        // alg: none attack
        let b64 = &base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let forged = format!(
            "{}.{}.",
            b64.encode(br#"{"alg":"none","typ":"JWT"}"#),
            b64.encode(br#"{"group":"demo","exp":9999999999}"#)
        );
        assert!(verifier.verify_at(&forged, 700).is_err());
    }
}
