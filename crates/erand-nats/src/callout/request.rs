//! Decoded `authorization_request` claims published on `$SYS.REQ.USER.AUTH`.

use serde_json::Value;

/// Fields extracted from a verified `authorization_request` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    /// `nats.server_id.id` — becomes the response `aud`.
    pub server_id: String,
    /// `nats.user_key` (or `nats.user_nkey`) — becomes the response/user JWT `sub`.
    pub user_key: String,
    /// `nats.client_info.host` — client source address seen by the broker.
    pub client_ip: String,
    /// `nats.client_info.nonce` — optional `INFO` server nonce.
    pub server_nonce: Option<String>,
    /// `nats.connect_opts.auth_token` — `hex(VAT1 token bytes)`.
    pub auth_token: Option<String>,
    /// `nats.connect_opts.name` — carries the Sentinel's `ML-DSA-65` `vsa2|` source assertion.
    pub connect_name: Option<String>,
}

/// Request claims failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestError(pub &'static str);

impl AuthRequest {
    /// Extracts [`AuthRequest`] from verified JSON claims.
    pub fn from_claims(claims: &Value) -> Result<Self, RequestError> {
        let nats = claims.get("nats").ok_or(RequestError("no nats claim"))?;
        if nats.get("type").and_then(Value::as_str) != Some("authorization_request") {
            return Err(RequestError("not an authorization_request"));
        }
        let s = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_owned);
        let server_id = s(nats.pointer("/server_id/id")).ok_or(RequestError("no server id"))?;
        let user_key = s(nats.get("user_key"))
            .or_else(|| s(nats.get("user_nkey")))
            .ok_or(RequestError("no user_key"))?;
        if server_id.is_empty() || user_key.is_empty() {
            return Err(RequestError("empty server id / user key"));
        }
        Ok(Self {
            server_id,
            user_key,
            client_ip: s(nats.pointer("/client_info/host")).unwrap_or_default(),
            server_nonce: s(nats.pointer("/client_info/nonce")).filter(|n| !n.is_empty()),
            auth_token: s(nats.pointer("/connect_opts/auth_token")),
            connect_name: s(nats.pointer("/connect_opts/name")),
        })
    }
}
