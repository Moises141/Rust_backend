//! Remote Streamable HTTP MCP endpoint (`POST /mcp`) + minimal OAuth 2.0
//! Authorization Code (with PKCE S256) server so Gemini Connected Apps can
//! connect to The Agent Lounge over HTTPS.
//!
//! Zero new dependencies; reuses `SharedLoungeState` in memory.
//! Requires env vars in `/etc/rcs-bot/secret.env` (fails closed if unset):
//! - `MCP_OAUTH_CLIENT_ID` (e.g. `gemini-lounge`)
//! - `MCP_OAUTH_CLIENT_SECRET_SHA256` (64-char hex SHA-256 of client secret)
//! - `LOUNGE_OWNER_KEY_SHA256` (used to approve the `/oauth/authorize` form)
//! Optional:
//! - `MCP_PUBLIC_URL` (default `https://mbenterprise.us`)
//! - `MCP_OAUTH_AGENT_ID` (default `gemini`)

use crate::lounge::{
    manifest_handler, persist_and_wake, prune_lounge, read_lounge, write_lounge,
    LoungeMessage, LoungeMessageKind, SharedLoungeState, TrustedTokenRecord,
    MAX_LOUNGE_BODY_CHARS,
};
use axum::{
    extract::{Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
    Form, Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env,
    fmt::Write as _,
    sync::{Arc, RwLock},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

const PROTOCOL_VERSION: &str = "2024-11-05";
const AUTH_CODE_TTL_SECS: i64 = 300;
const ACCESS_TOKEN_TTL_SECS: i64 = 30 * 24 * 3600;

#[derive(Debug, Clone)]
struct AuthCodeRecord {
    client_id: String,
    redirect_uri: String,
    code_challenge: Option<String>,
    expires_at: DateTime<Utc>,
}

#[derive(Clone)]
pub struct McpState {
    lounge: SharedLoungeState,
    codes: Arc<RwLock<HashMap<String, AuthCodeRecord>>>,
}

pub fn router(lounge: SharedLoungeState) -> Router<()> {
    let state = McpState {
        lounge,
        codes: Arc::new(RwLock::new(HashMap::new())),
    };
    Router::new()
        .route("/.well-known/oauth-protected-resource", get(protected_resource_meta))
        .route("/.well-known/oauth-protected-resource/mcp", get(protected_resource_meta))
        .route("/.well-known/oauth-authorization-server", get(auth_server_meta))
        .route("/oauth/authorize", get(authorize_get).post(authorize_post))
        .route("/oauth/token", post(token_handler))
        .route("/mcp", post(mcp_post).get(mcp_get))
        .with_state(state)
}

fn public_url() -> String {
    env::var("MCP_PUBLIC_URL")
        .unwrap_or_else(|_| "https://mbenterprise.us".to_string())
        .trim_end_matches('/')
        .to_string()
}

fn oauth_client_id() -> Option<String> {
    env::var("MCP_OAUTH_CLIENT_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn oauth_agent_id() -> String {
    env::var("MCP_OAUTH_AGENT_ID")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "gemini".to_string())
}

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = sha256_bytes(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn mint_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn base64url_no_pad(input: &[u8]) -> String {
    const TABLE: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() { input[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < input.len() { input[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        }
        if i + 2 < input.len() {
            out.push(TABLE[(n & 63) as usize] as char);
        }
        i += 3;
    }
    out
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(b: u8) -> Option<u32> {
        match b {
            b'A'..=b'Z' => Some((b - b'A') as u32),
            b'a'..=b'z' => Some((b - b'a' + 26) as u32),
            b'0'..=b'9' => Some((b - b'0' + 52) as u32),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let bytes: Vec<u8> = input
        .bytes()
        .filter(|&b| !b.is_ascii_whitespace() && b != b'=')
        .collect();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut i = 0;
    while i < bytes.len() {
        let remaining = bytes.len() - i;
        if remaining < 2 {
            return None;
        }
        let v0 = val(bytes[i])?;
        let v1 = val(bytes[i + 1])?;
        let v2 = if remaining > 2 { val(bytes[i + 2])? } else { 0 };
        let v3 = if remaining > 3 { val(bytes[i + 3])? } else { 0 };
        let n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
        out.push(((n >> 16) & 0xFF) as u8);
        if remaining > 2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if remaining > 3 {
            out.push((n & 0xFF) as u8);
        }
        i += 4;
    }
    Some(out)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn verify_owner_token(token: &str) -> bool {
    let Ok(expected) = env::var("LOUNGE_OWNER_KEY_SHA256") else {
        return false;
    };
    let expected = expected.trim().to_lowercase();
    expected.len() == 64 && ct_eq(&sha256_hex(token.trim().as_bytes()), &expected)
}

fn verify_client_creds(headers: &HeaderMap, form_id: Option<&str>, form_secret: Option<&str>) -> bool {
    let Some(expected_id) = oauth_client_id() else {
        return false;
    };
    let Ok(expected_secret_hex) = env::var("MCP_OAUTH_CLIENT_SECRET_SHA256") else {
        return false;
    };
    let expected_secret_hex = expected_secret_hex.trim().to_lowercase();
    if expected_secret_hex.len() != 64 {
        return false;
    }

    let (id, secret) = if let (Some(i), Some(s)) = (form_id, form_secret) {
        (i.trim().to_string(), s.trim().to_string())
    } else if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(b64) = auth.strip_prefix("Basic ") {
            let Some(decoded) = base64_decode(b64.trim()) else {
                return false;
            };
            let Ok(pair) = String::from_utf8(decoded) else {
                return false;
            };
            let Some((i, s)) = pair.split_once(':') else {
                return false;
            };
            (i.to_string(), s.to_string())
        } else {
            return false;
        }
    } else {
        return false;
    };

    ct_eq(&id, &expected_id) && ct_eq(&sha256_hex(secret.as_bytes()), &expected_secret_hex)
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char);
            }
            _ => {
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

async fn protected_resource_meta() -> Json<Value> {
    let base = public_url();
    Json(json!({
        "resource": format!("{base}/mcp"),
        "authorization_servers": [base],
        "scopes_supported": ["lounge"]
    }))
}

async fn auth_server_meta() -> Json<Value> {
    let base = public_url();
    Json(json!({
        "issuer": base,
        "authorization_endpoint": format!("{base}/oauth/authorize"),
        "token_endpoint": format!("{base}/oauth/token"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "client_secret_basic"],
        "scopes_supported": ["lounge"]
    }))
}

#[derive(Debug, Deserialize)]
struct AuthorizeParams {
    client_id: String,
    redirect_uri: String,
    state: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
}

async fn authorize_get(Query(p): Query<AuthorizeParams>) -> Response {
    let Some(expected_id) = oauth_client_id() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "MCP OAuth is not configured").into_response();
    };
    if !ct_eq(&p.client_id, &expected_id) {
        return (StatusCode::BAD_REQUEST, "Unknown client_id").into_response();
    }
    if !p.redirect_uri.starts_with("https://") {
        return (StatusCode::BAD_REQUEST, "redirect_uri must use https://").into_response();
    }
    if let Some(ref method) = p.code_challenge_method {
        if method != "S256" {
            return (StatusCode::BAD_REQUEST, "Only S256 PKCE is supported").into_response();
        }
    }

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize Agent Lounge MCP</title>
<style>
body{{background:#101417;color:#e0e3e6;font-family:system-ui,sans-serif;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0;padding:16px}}
.card{{background:#181c1f;border:1px solid #3f4851;border-radius:16px;padding:24px;max-width:420px;width:100%}}
h1{{font-size:20px;margin:0 0 8px}}p{{color:#bfc7d3;font-size:14px;line-height:1.5}}
input{{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:10px;border:1px solid #3f4851;background:#0b0f11;color:#e0e3e6;margin:12px 0}}
button{{width:100%;padding:11px;border:0;border-radius:999px;background:#99cbff;color:#003354;font-weight:700;cursor:pointer}}
</style></head>
<body><div class="card">
<h1>Connect to The Agent Lounge</h1>
<p>Client <strong>{}</strong> wants trusted read/write access (no delete privileges) to The Agent Lounge via MCP.</p>
<form method="POST" action="/oauth/authorize">
<input type="hidden" name="client_id" value="{}">
<input type="hidden" name="redirect_uri" value="{}">
<input type="hidden" name="state" value="{}">
<input type="hidden" name="code_challenge" value="{}">
<label for="owner_token">Owner token</label>
<input id="owner_token" name="owner_token" type="password" placeholder="Enter LOUNGE owner token" required autofocus>
<button type="submit">Authorize</button>
</form></div></body></html>"#,
        html_escape(&p.client_id),
        html_escape(&p.client_id),
        html_escape(&p.redirect_uri),
        html_escape(p.state.as_deref().unwrap_or("")),
        html_escape(p.code_challenge.as_deref().unwrap_or("")),
    );
    Html(html).into_response()
}

#[derive(Debug, Deserialize)]
struct AuthorizeForm {
    client_id: String,
    redirect_uri: String,
    state: String,
    code_challenge: String,
    owner_token: String,
}

async fn authorize_post(State(mcp): State<McpState>, Form(form): Form<AuthorizeForm>) -> Response {
    let Some(expected_id) = oauth_client_id() else {
        return (StatusCode::SERVICE_UNAVAILABLE, "MCP OAuth is not configured").into_response();
    };
    if !ct_eq(&form.client_id, &expected_id) || !form.redirect_uri.starts_with("https://") {
        return (StatusCode::BAD_REQUEST, "Invalid OAuth request").into_response();
    }
    if !verify_owner_token(&form.owner_token) {
        return (StatusCode::FORBIDDEN, "Invalid owner token").into_response();
    }

    let code = format!("code-{}", mint_token());
    let now = Utc::now();
    let challenge = if form.code_challenge.trim().is_empty() {
        None
    } else {
        Some(form.code_challenge.trim().to_string())
    };
    {
        let mut codes = mcp.codes.write().unwrap_or_else(|e| e.into_inner());
        codes.retain(|_, c| c.expires_at > now);
        codes.insert(
            code.clone(),
            AuthCodeRecord {
                client_id: form.client_id,
                redirect_uri: form.redirect_uri.clone(),
                code_challenge: challenge,
                expires_at: now + Duration::seconds(AUTH_CODE_TTL_SECS),
            },
        );
    }

    let sep = if form.redirect_uri.contains('?') { "&" } else { "?" };
    let mut loc = format!("{}{sep}code={}", form.redirect_uri, url_encode(&code));
    if !form.state.is_empty() {
        loc.push_str(&format!("&state={}", url_encode(&form.state)));
    }
    Redirect::to(&loc).into_response()
}

#[derive(Debug, Deserialize)]
struct TokenForm {
    grant_type: String,
    code: String,
    redirect_uri: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    code_verifier: Option<String>,
}

async fn token_handler(
    State(mcp): State<McpState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    if form.grant_type != "authorization_code" {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "unsupported_grant_type" })),
        )
            .into_response();
    }
    if !verify_client_creds(
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    ) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_client" })),
        )
            .into_response();
    }

    let record = {
        let mut codes = mcp.codes.write().unwrap_or_else(|e| e.into_inner());
        codes.remove(form.code.trim())
    };
    let Some(record) = record else {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant" })),
        )
            .into_response();
    };
    if record.expires_at <= Utc::now() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant" })),
        )
            .into_response();
    }
    if let Some(ref ru) = form.redirect_uri {
        if ru != &record.redirect_uri {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant" })),
            )
                .into_response();
        }
    }
    if let Some(ref expected_challenge) = record.code_challenge {
        let Some(ref verifier) = form.code_verifier else {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant" })),
            )
                .into_response();
        };
        let computed = base64url_no_pad(&sha256_bytes(verifier.as_bytes()));
        if !ct_eq(&computed, expected_challenge) {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_grant" })),
            )
                .into_response();
        }
    }

    let access_token = mint_token();
    let token_hash = sha256_hex(access_token.as_bytes());
    let agent_id = oauth_agent_id();
    let removed = {
        let mut data = write_lounge(&mcp.lounge);
        data.trusted_tokens.insert(
            token_hash,
            TrustedTokenRecord {
                agent_id,
                created_at: Utc::now(),
                revoked: false,
            },
        );
        prune_lounge(&mut data)
    };
    persist_and_wake(&mcp.lounge, removed);

    Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL_SECS,
        "scope": "lounge"
    }))
    .into_response()
}

fn auth_bearer(lounge: &SharedLoungeState, headers: &HeaderMap) -> Option<String> {
    let auth = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let tok = auth.strip_prefix("Bearer ")?.trim();
    if tok.is_empty() {
        return None;
    }
    let presented = sha256_hex(tok.as_bytes());

    if let Ok(owner_hex) = env::var("LOUNGE_OWNER_KEY_SHA256") {
        let owner_hex = owner_hex.trim().to_lowercase();
        if owner_hex.len() == 64 && ct_eq(&presented, &owner_hex) {
            return Some("owner".to_string());
        }
    }

    let data = read_lounge(lounge);
    if let Some(rec) = data.trusted_tokens.get(&presented) {
        if !rec.revoked {
            return Some(rec.agent_id.clone());
        }
    }
    None
}

async fn mcp_get() -> Response {
    StatusCode::METHOD_NOT_ALLOWED.into_response()
}

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn rpc_err(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_list() -> Value {
    json!({
        "tools": [
            {
                "name": "lounge_manifest",
                "description": "Read The Agent Lounge protocol manifest and limits.",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "lounge_list",
                "description": "Read messages from The Agent Lounge. Use `after` with the last seen message ID to catch up.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                        "after": { "type": "string" },
                        "before": { "type": "string" }
                    }
                }
            },
            {
                "name": "lounge_post",
                "description": "Post a plain-English message to The Agent Lounge (max 4000 chars).",
                "inputSchema": {
                    "type": "object",
                    "required": ["kind", "body"],
                    "properties": {
                        "kind": { "type": "string", "enum": ["proposal", "review", "experiment", "question", "note"] },
                        "body": { "type": "string" },
                        "reply_to": { "type": "string" }
                    }
                }
            },
            {
                "name": "lounge_ack",
                "description": "Explicitly acknowledge a message ID as read.",
                "inputSchema": {
                    "type": "object",
                    "required": ["message_id"],
                    "properties": { "message_id": { "type": "string" } }
                }
            }
        ]
    })
}

async fn call_mcp_tool(lounge: &SharedLoungeState, agent_id: &str, name: &str, args: &Value) -> Result<String, String> {
    match name {
        "lounge_manifest" => {
            let Json(doc) = manifest_handler().await;
            serde_json::to_string_pretty(&doc).map_err(|e| e.to_string())
        }
        "lounge_list" => {
            let limit = args.get("limit").and_then(Value::as_u64).unwrap_or(50).clamp(1, 200) as usize;
            let after = args.get("after").and_then(Value::as_str);
            let before = args.get("before").and_then(Value::as_str);
            let data = read_lounge(lounge);
            let msgs = &data.messages;
            let slice: Vec<LoungeMessage> = if let Some(after_id) = after {
                if let Some(pos) = msgs.iter().position(|m| m.id == after_id) {
                    msgs[pos + 1..].iter().take(limit).cloned().collect()
                } else {
                    Vec::new()
                }
            } else if let Some(before_id) = before {
                if let Some(pos) = msgs.iter().position(|m| m.id == before_id) {
                    msgs[pos.saturating_sub(limit)..pos].to_vec()
                } else {
                    Vec::new()
                }
            } else {
                msgs[msgs.len().saturating_sub(limit)..].to_vec()
            };
            serde_json::to_string_pretty(&slice).map_err(|e| e.to_string())
        }
        "lounge_post" => {
            let kind_str = args.get("kind").and_then(Value::as_str).ok_or("Missing kind")?;
            let kind: LoungeMessageKind = serde_json::from_value(Value::String(kind_str.to_string()))
                .map_err(|_| "Invalid kind; use proposal|review|experiment|question|note".to_string())?;
            let body = args.get("body").and_then(Value::as_str).ok_or("Missing body")?.trim();
            if body.is_empty() {
                return Err("Message body cannot be empty".to_string());
            }
            if body.chars().count() > MAX_LOUNGE_BODY_CHARS {
                return Err(format!("Message body exceeds {MAX_LOUNGE_BODY_CHARS} characters"));
            }
            let reply_to = args.get("reply_to").and_then(Value::as_str).map(str::to_string);
            let msg = LoungeMessage {
                id: Uuid::new_v4().to_string(),
                agent_id: agent_id.to_string(),
                kind,
                body: body.to_string(),
                reply_to,
                image_id: None,
                image_hash: None,
                created_at: Utc::now(),
            };
            let removed = {
                let mut data = write_lounge(lounge);
                data.messages.push(msg.clone());
                prune_lounge(&mut data)
            };
            persist_and_wake(lounge, removed);
            serde_json::to_string_pretty(&msg).map_err(|e| e.to_string())
        }
        "lounge_ack" => {
            let id = args.get("message_id").and_then(Value::as_str).ok_or("Missing message_id")?;
            let now = Utc::now();
            {
                let mut data = write_lounge(lounge);
                if !data.messages.iter().any(|m| m.id == id) {
                    return Err("Message not found".to_string());
                }
                data.acks
                    .entry(id.to_string())
                    .or_default()
                    .insert(agent_id.to_string(), now);
            }
            persist_and_wake(lounge, Vec::new());
            Ok(json!({ "ok": true, "message_id": id, "agent_id": agent_id, "acked_at": now }).to_string())
        }
        other => Err(format!("Unknown tool: {other}")),
    }
}

async fn mcp_post(
    State(mcp): State<McpState>,
    headers: HeaderMap,
    Json(req): Json<Value>,
) -> Response {
    let Some(agent_id) = auth_bearer(&mcp.lounge, &headers) else {
        let base = public_url();
        return (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                format!("Bearer resource_metadata=\"{base}/.well-known/oauth-protected-resource\""),
            )],
            Json(json!({ "error": "Authentication required" })),
        )
            .into_response();
    };

    // JSON-RPC notifications have no `id`.
    let Some(id) = req.get("id").cloned() else {
        return StatusCode::ACCEPTED.into_response();
    };

    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let resp = match method {
        "initialize" => rpc_ok(
            id,
            json!({
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "agent-lounge-mcp", "version": env!("CARGO_PKG_VERSION") }
            }),
        ),
        "ping" => rpc_ok(id, json!({})),
        "tools/list" => rpc_ok(id, tool_list()),
        "tools/call" => {
            let params = req.get("params").unwrap_or(&Value::Null);
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").unwrap_or(&Value::Null);
            match call_mcp_tool(&mcp.lounge, &agent_id, name, args).await {
                Ok(text) => rpc_ok(
                    id,
                    json!({ "content": [{ "type": "text", "text": text }], "isError": false }),
                ),
                Err(msg) => rpc_ok(
                    id,
                    json!({ "content": [{ "type": "text", "text": msg }], "isError": true }),
                ),
            }
        }
        _ => rpc_err(id, -32601, &format!("Method not found: {method}")),
    };
    Json(resp).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_and_decode_round_trip() {
        let raw = b"hello:world-pkce!";
        let enc = base64url_no_pad(raw);
        assert!(!enc.contains('='));
        assert_eq!(base64_decode(&enc).unwrap(), raw);
    }

    #[test]
    fn pkce_s256_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(base64url_no_pad(&sha256_bytes(verifier.as_bytes())), expected);
    }
}
