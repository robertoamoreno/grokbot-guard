use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::HeaderMap;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::config::decode_whsec_secret;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum WebhookAuthError {
    #[error("missing or invalid custom auth header")]
    CustomHeaderMismatch,
    #[error("missing required webhook header: {0}")]
    MissingHeader(&'static str),
    #[error("invalid webhook header value for {0}")]
    InvalidHeader(&'static str),
    #[error("webhook timestamp outside allowed skew window")]
    TimestampSkewExceeded,
    #[error("webhook signature verification failed")]
    InvalidSignature,
}

#[derive(Debug, Clone)]
pub struct VerifiedWebhookHeaders {
    pub webhook_id: String,
    pub webhook_timestamp: i64,
}

#[derive(Debug, Clone)]
pub struct WebhookVerifier {
    decoded_secrets: Vec<Vec<u8>>,
    max_skew_secs: i64,
    custom_auth_headers: HashMap<String, String>,
}

impl WebhookVerifier {
    pub fn new(
        secrets: &[String],
        max_skew_secs: i64,
        custom_auth_headers: HashMap<String, String>,
    ) -> Result<Self, String> {
        let mut decoded_secrets = Vec::with_capacity(secrets.len());
        for secret in secrets {
            decoded_secrets.push(decode_whsec_secret(secret)?);
        }
        let normalized_headers = custom_auth_headers
            .into_iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), v))
            .collect();
        Ok(Self {
            decoded_secrets,
            max_skew_secs,
            custom_auth_headers: normalized_headers,
        })
    }

    pub fn verify(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
    ) -> Result<VerifiedWebhookHeaders, WebhookAuthError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        self.verify_at(headers, raw_body, now)
    }

    pub fn verify_at(
        &self,
        headers: &HeaderMap,
        raw_body: &[u8],
        now_unix_secs: i64,
    ) -> Result<VerifiedWebhookHeaders, WebhookAuthError> {
        // 1. Verify configured custom auth headers (constant-time)
        for (name, expected_val) in &self.custom_auth_headers {
            let actual = headers
                .get(name.as_str())
                .and_then(|v| v.to_str().ok())
                .ok_or(WebhookAuthError::CustomHeaderMismatch)?;
            if !bool::from(actual.as_bytes().ct_eq(expected_val.as_bytes())) {
                return Err(WebhookAuthError::CustomHeaderMismatch);
            }
        }

        // 2. Extract Standard Webhooks headers
        let webhook_id = header_str(headers, "webhook-id")?;
        if webhook_id.is_empty() {
            return Err(WebhookAuthError::InvalidHeader("webhook-id"));
        }

        let ts_raw = header_str(headers, "webhook-timestamp")?;
        let webhook_timestamp = ts_raw
            .parse::<i64>()
            .map_err(|_| WebhookAuthError::InvalidHeader("webhook-timestamp"))?;

        if (now_unix_secs - webhook_timestamp).abs() > self.max_skew_secs {
            return Err(WebhookAuthError::TimestampSkewExceeded);
        }

        let sig_header = header_str(headers, "webhook-signature")?;

        // 3. Parse v1,<base64> signatures (Standard Webhooks allows space-delimited signatures)
        let mut candidate_sigs: Vec<Vec<u8>> = Vec::new();
        for token in sig_header.split_whitespace() {
            if let Some(b64_sig) = token.strip_prefix("v1,")
                && let Ok(decoded) = STANDARD
                    .decode(b64_sig)
                    .or_else(|_| STANDARD_NO_PAD.decode(b64_sig.trim_end_matches('=')))
            {
                candidate_sigs.push(decoded);
            }
        }

        if candidate_sigs.is_empty() {
            return Err(WebhookAuthError::InvalidSignature);
        }

        // 4. Verify HMAC-SHA256 over "{webhook-id}.{webhook-timestamp}.{raw_body}"
        for secret_bytes in &self.decoded_secrets {
            for sig_bytes in &candidate_sigs {
                let mut mac = HmacSha256::new_from_slice(secret_bytes)
                    .map_err(|_| WebhookAuthError::InvalidSignature)?;
                mac.update(webhook_id.as_bytes());
                mac.update(b".");
                mac.update(ts_raw.as_bytes());
                mac.update(b".");
                mac.update(raw_body);
                if mac.verify_slice(sig_bytes).is_ok() {
                    return Ok(VerifiedWebhookHeaders {
                        webhook_id: webhook_id.to_string(),
                        webhook_timestamp,
                    });
                }
            }
        }

        Err(WebhookAuthError::InvalidSignature)
    }
}

/// Sign a payload using Standard Webhooks format (`v1,<base64>`) for testing and tooling.
pub fn sign_standard_webhook(
    secret: &str,
    webhook_id: &str,
    timestamp: i64,
    raw_body: &[u8],
) -> Result<String, String> {
    let secret_bytes = decode_whsec_secret(secret)?;
    let mut mac =
        HmacSha256::new_from_slice(&secret_bytes).map_err(|e| format!("hmac init failed: {e}"))?;
    let ts_str = timestamp.to_string();
    mac.update(webhook_id.as_bytes());
    mac.update(b".");
    mac.update(ts_str.as_bytes());
    mac.update(b".");
    mac.update(raw_body);
    let signature = mac.finalize().into_bytes();
    Ok(format!("v1,{}", STANDARD.encode(signature)))
}

fn header_str<'a>(headers: &'a HeaderMap, name: &'static str) -> Result<&'a str, WebhookAuthError> {
    let value = headers
        .get(name)
        .ok_or(WebhookAuthError::MissingHeader(name))?;
    value
        .to_str()
        .map_err(|_| WebhookAuthError::InvalidHeader(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn verifies_primary_and_rotated_secrets() {
        let old_secret = "whsec_b2xkLXNlY3JldC1rZXktMTIzNDU2";
        let new_secret = "whsec_bmV3LXNlY3JldC1rZXktMTIzNDU2";
        let verifier = WebhookVerifier::new(
            &[new_secret.to_string(), old_secret.to_string()],
            300,
            HashMap::new(),
        )
        .expect("verifier init");

        let body = br#"{"type":"prompt","request_id":"req_1"}"#;
        let ts = 1_796_832_000_i64;
        let sig_old = sign_standard_webhook(old_secret, "req_1", ts, body).unwrap();

        let mut headers = HeaderMap::new();
        headers.insert("webhook-id", HeaderValue::from_static("req_1"));
        headers.insert(
            "webhook-timestamp",
            HeaderValue::from_str(&ts.to_string()).unwrap(),
        );
        headers.insert(
            "webhook-signature",
            HeaderValue::from_str(&sig_old).unwrap(),
        );

        let verified = verifier.verify_at(&headers, body, ts + 10).unwrap();
        assert_eq!(verified.webhook_id, "req_1");

        // Tampered body must fail
        let tampered = br#"{"type":"prompt","request_id":"req_2"}"#;
        assert!(matches!(
            verifier.verify_at(&headers, tampered, ts + 10),
            Err(WebhookAuthError::InvalidSignature)
        ));

        // Expired timestamp must fail
        assert!(matches!(
            verifier.verify_at(&headers, body, ts + 301),
            Err(WebhookAuthError::TimestampSkewExceeded)
        ));
    }
}
