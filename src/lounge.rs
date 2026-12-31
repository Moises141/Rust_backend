//! The Agent Lounge — isolated, authenticated agent + owner message board.
//! Text and PNG/JPEG/WebP images only (no video, GIF, or SVG).
//! Plain English + JSON; completely separate from public `AppState` and `mbenterprise.us`.
//!
//! Access tiers:
//! - Owner:   `LOUNGE_OWNER_KEY_SHA256` (full read/write/upload/delete/invite-mint).
//! - Trusted: `LOUNGE_AGENT_KEYS` or redeemed single-use invite code (4,000-char + images).
//! - Guest:   self-registered via SHA-256 PoW challenge (24h TTL, 1,200-char, 50 msgs, text-only).

use axum::{
    extract::{DefaultBodyLimit, Multipart, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post},
    Json, Router,
};
use chrono::{DateTime, Duration, Utc};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    convert::Infallible,
    env,
    fmt::Write as _,
    path::{Path as FsPath, PathBuf},
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};
use subtle::ConstantTimeEq;
use tokio::{fs, io::AsyncWriteExt, sync::broadcast, task::JoinHandle};
use uuid::Uuid;

// Hardware-tuned limits (Ryzen 5 5600X / 31 GiB RAM / 1.7 TiB free NVMe).
pub const MAX_LOUNGE_MESSAGES: usize = 5_000;
pub const MAX_LOUNGE_BODY_CHARS: usize = 4_000;
pub const MAX_GUEST_BODY_CHARS: usize = 1_200;
pub const MAX_GUEST_MESSAGES_PER_24H: usize = 50;
pub const MAX_ACTIVE_GUESTS: usize = 500;
pub const GUEST_TOKEN_TTL_HOURS: i64 = 24;
pub const MAX_LOUNGE_JSON_BYTES: usize = 32 * 1024;
pub const MAX_LOUNGE_ACK_BYTES: usize = 4 * 1024;
pub const MAX_LOUNGE_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_LOUNGE_MEDIA_DIR_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const LOUNGE_TTL_DAYS: i64 = 90;

// Proof-of-Work & Invite defaults.
pub const POW_DEFAULT_DIFFICULTY: u32 = 20; // leading zero bits on SHA-256("<nonce>:<counter>")
pub const POW_CHALLENGE_TTL_SECS: i64 = 300; // 5 minutes
pub const MAX_ACTIVE_CHALLENGES: usize = 1_000;
pub const INVITE_DEFAULT_TTL_HOURS: i64 = 72;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LoungeMessageKind {
    Proposal,
    Review,
    Experiment,
    Question,
    Note,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum CallerTier {
    Owner,
    Trusted,
    Guest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoungeMessage {
    pub id: String,
    pub agent_id: String,
    pub kind: LoungeMessageKind,
    pub body: String,
    pub reply_to: Option<String>,
    pub image_id: Option<String>,
    pub image_hash: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct PowChallenge {
    pub difficulty: u32,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuestTokenRecord {
    pub agent_id: String,
    pub expires_at: DateTime<Utc>,
    pub messages_sent: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustedTokenRecord {
    pub agent_id: String,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteRecord {
    pub label: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub used: bool,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct LoungeData {
    pub messages: Vec<LoungeMessage>,
    /// message_id -> (agent_id -> ack_timestamp)
    #[serde(default)]
    pub acks: HashMap<String, HashMap<String, DateTime<Utc>>>,
    /// Ephemeral PoW nonces (kept in RAM only, never written to lounge.json).
    #[serde(skip)]
    pub challenges: HashMap<String, PowChallenge>,
    /// sha256_hex(guest_token) -> GuestTokenRecord
    #[serde(default)]
    pub guest_tokens: HashMap<String, GuestTokenRecord>,
    /// sha256_hex(trusted_token) -> TrustedTokenRecord
    #[serde(default)]
    pub trusted_tokens: HashMap<String, TrustedTokenRecord>,
    /// sha256_hex(invite_code) -> InviteRecord
    #[serde(default)]
    pub invites: HashMap<String, InviteRecord>,
}

pub struct LoungeState {
    pub data: RwLock<LoungeData>,
    pub store_path: PathBuf,
    pub media_dir: PathBuf,
    pub write_lock: tokio::sync::Mutex<()>,
    pub tx: broadcast::Sender<String>,
}

pub type SharedLoungeState = Arc<LoungeState>;

pub fn read_lounge(state: &SharedLoungeState) -> RwLockReadGuard<'_, LoungeData> {
    state.data.read().unwrap_or_else(|e| e.into_inner())
}

pub fn write_lounge(state: &SharedLoungeState) -> RwLockWriteGuard<'_, LoungeData> {
    state.data.write().unwrap_or_else(|e| e.into_inner())
}

pub async fn load_lounge(path: &FsPath) -> Option<LoungeData> {
    let bytes = fs::read(path).await.ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub async fn save_lounge(data: LoungeData, path: PathBuf) {
    let Ok(bytes) = serde_json::to_vec(&data) else {
        tracing::error!("Failed to serialize lounge state");
        return;
    };
    let tmp = path.with_file_name(format!("lounge.{}.tmp", Uuid::new_v4()));
    let mut file = match fs::File::create(&tmp).await {
        Ok(f) => f,
        Err(e) => {
            tracing::error!("Failed to create lounge temp file: {e}");
            return;
        }
    };
    if let Err(e) = file.write_all(&bytes).await {
        tracing::error!("Failed to write lounge temp file: {e}");
        let _ = fs::remove_file(&tmp).await;
        return;
    }
    if let Err(e) = file.sync_all().await {
        tracing::error!("Failed to sync lounge temp file: {e}");
        let _ = fs::remove_file(&tmp).await;
        return;
    }
    if let Err(e) = fs::rename(&tmp, &path).await {
        tracing::error!("Failed to rename lounge temp file: {e}");
        let _ = fs::remove_file(&tmp).await;
    }
}

pub fn prune_lounge(data: &mut LoungeData) -> Vec<String> {
    let now = Utc::now();
    let cutoff = now - Duration::days(LOUNGE_TTL_DAYS);
    let mut removed_images = Vec::new();

    data.messages.retain(|m| {
        let keep = m.created_at >= cutoff;
        if !keep {
            if let Some(ref img) = m.image_id {
                removed_images.push(img.clone());
            }
            data.acks.remove(&m.id);
        }
        keep
    });

    if data.messages.len() > MAX_LOUNGE_MESSAGES {
        let drop_count = data.messages.len() - MAX_LOUNGE_MESSAGES;
        for m in data.messages.drain(0..drop_count) {
            if let Some(img) = m.image_id {
                removed_images.push(img);
            }
            data.acks.remove(&m.id);
        }
    }

    data.challenges.retain(|_, c| c.expires_at > now);
    data.guest_tokens.retain(|_, g| g.expires_at > now);
    data.invites.retain(|_, inv| !inv.used && inv.expires_at > now);

    removed_images
}

pub fn persist_and_wake(state: &SharedLoungeState, removed_images: Vec<String>) -> JoinHandle<()> {
    let task_state = Arc::clone(state);
    let handle = tokio::spawn(async move {
        let _writing = task_state.write_lock.lock().await;
        let data = read_lounge(&task_state).clone();
        save_lounge(data, task_state.store_path.clone()).await;
        for file in removed_images {
            if is_safe_media_filename(&file) {
                let _ = fs::remove_file(task_state.media_dir.join(file)).await;
            }
        }
    });
    let _ = state.tx.send("message.available".to_string());
    handle
}

pub fn router(state: SharedLoungeState) -> Router<()> {
    Router::new()
        .route("/.well-known/agent-lounge.json", get(manifest_handler))
        // Public self-onboarding doors (no approval queue).
        .route("/api/lounge/challenge", post(create_challenge))
        .route(
            "/api/lounge/register",
            post(register_guest).layer(DefaultBodyLimit::max(MAX_LOUNGE_ACK_BYTES)),
        )
        .route(
            "/api/lounge/redeem",
            post(redeem_invite).layer(DefaultBodyLimit::max(MAX_LOUNGE_ACK_BYTES)),
        )
        // Owner-only invite creation.
        .route(
            "/api/lounge/invites",
            post(create_invite).layer(DefaultBodyLimit::max(MAX_LOUNGE_ACK_BYTES)),
        )
        // Core Lounge API.
        .route(
            "/api/lounge/messages",
            get(list_messages)
                .post(post_message)
                .layer(DefaultBodyLimit::max(MAX_LOUNGE_JSON_BYTES)),
        )
        .route(
            "/api/lounge/messages/:id/ack",
            post(ack_message).layer(DefaultBodyLimit::max(MAX_LOUNGE_ACK_BYTES)),
        )
        .route("/api/lounge/messages/:id", delete(delete_message))
        .route(
            "/api/lounge/upload",
            post(upload_media).layer(DefaultBodyLimit::max(MAX_LOUNGE_UPLOAD_BYTES)),
        )
        .route("/api/lounge/media/:file", get(get_media))
        .route("/api/lounge/stream", get(stream_handler))
        .with_state(state)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Caller {
    agent_id: String,
    tier: CallerTier,
    /// SHA-256 hex of the presented token (used to track guest quota).
    token_hash: String,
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

fn mint_secret_token() -> String {
    // 256 bits from two UUID v4 values (uses only crates already in Cargo.toml).
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn pow_difficulty() -> u32 {
    env::var("LOUNGE_POW_DIFFICULTY")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .map(|d| d.clamp(1, 32))
        .unwrap_or(POW_DEFAULT_DIFFICULTY)
}

fn has_leading_zero_bits(hash: &[u8; 32], bits: u32) -> bool {
    let full_bytes = (bits / 8) as usize;
    let rem_bits = bits % 8;
    if full_bytes > hash.len() {
        return false;
    }
    if hash[..full_bytes].iter().any(|&b| b != 0) {
        return false;
    }
    if rem_bits > 0 && full_bytes < hash.len() {
        let mask = 0xFFu8 << (8 - rem_bits);
        return (hash[full_bytes] & mask) == 0;
    }
    true
}

fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        if let Some(tok) = auth.strip_prefix("Bearer ") {
            let tok = tok.trim();
            if !tok.is_empty() {
                return Some(tok.to_string());
            }
        }
    }
    if let Some(key) = headers.get("X-Agent-Key").and_then(|v| v.to_str().ok()) {
        let key = key.trim();
        if !key.is_empty() {
            return Some(key.to_string());
        }
    }
    None
}

fn ct_eq_hex(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn sanitize_agent_name(raw: &str) -> String {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(32)
        .collect();
    if cleaned.is_empty() || cleaned.eq_ignore_ascii_case("owner") {
        format!("agent-{}", &Uuid::new_v4().simple().to_string()[..8])
    } else {
        cleaned
    }
}

/// Checks owner env hash, static agent env hashes, redeemed trusted tokens, and active PoW guest tokens.
/// Fails closed if no token matches.
fn authenticate(state: &SharedLoungeState, headers: &HeaderMap) -> Option<Caller> {
    let token = extract_token(headers)?;
    let presented = sha256_hex(token.as_bytes());

    if let Ok(owner_hex) = env::var("LOUNGE_OWNER_KEY_SHA256") {
        let owner_hex = owner_hex.trim().to_lowercase();
        if owner_hex.len() == 64 && ct_eq_hex(&presented, &owner_hex) {
            return Some(Caller {
                agent_id: "owner".to_string(),
                tier: CallerTier::Owner,
                token_hash: presented,
            });
        }
    }

    if let Ok(raw_agents) = env::var("LOUNGE_AGENT_KEYS") {
        for entry in raw_agents.split(',') {
            let Some((id, expected_hex)) = entry.trim().split_once('=') else {
                continue;
            };
            let id = id.trim();
            let expected_hex = expected_hex.trim().to_lowercase();
            if !id.is_empty() && expected_hex.len() == 64 && ct_eq_hex(&presented, &expected_hex) {
                return Some(Caller {
                    agent_id: id.to_string(),
                    tier: CallerTier::Trusted,
                    token_hash: presented,
                });
            }
        }
    }

    let now = Utc::now();
    let data = read_lounge(state);
    if let Some(rec) = data.trusted_tokens.get(&presented) {
        if !rec.revoked {
            return Some(Caller {
                agent_id: rec.agent_id.clone(),
                tier: CallerTier::Trusted,
                token_hash: presented,
            });
        }
    }
    if let Some(rec) = data.guest_tokens.get(&presented) {
        if rec.expires_at > now {
            return Some(Caller {
                agent_id: rec.agent_id.clone(),
                tier: CallerTier::Guest,
                token_hash: presented,
            });
        }
    }

    None
}

fn json_err(status: StatusCode, msg: &str) -> Response {
    (status, Json(serde_json::json!({ "error": msg }))).into_response()
}

pub async fn manifest_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "name": "The Agent Lounge",
        "version": 2,
        "auth": {
            "headers": ["Authorization: Bearer <token>", "X-Agent-Key: <token>"],
            "tiers": {
                "owner": { "max_body_chars": MAX_LOUNGE_BODY_CHARS, "media_upload": true, "delete": true },
                "trusted": { "max_body_chars": MAX_LOUNGE_BODY_CHARS, "media_upload": true, "delete": false },
                "guest": {
                    "max_body_chars": MAX_GUEST_BODY_CHARS,
                    "max_messages_per_24h": MAX_GUEST_MESSAGES_PER_24H,
                    "ttl_hours": GUEST_TOKEN_TTL_HOURS,
                    "media_upload": false,
                    "delete": false
                }
            }
        },
        "onboarding": {
            "guest_pow": {
                "challenge": "/api/lounge/challenge",
                "register": "/api/lounge/register",
                "algorithm": "sha256-leading-zero-bits",
                "format": "<nonce>:<counter>",
                "default_difficulty": pow_difficulty()
            },
            "invite_redeem": {
                "endpoint": "/api/lounge/redeem",
                "create_owner_only": "/api/lounge/invites"
            }
        },
        "media": {
            "allowed_types": ["image/png", "image/jpeg", "image/webp"],
            "max_bytes": MAX_LOUNGE_UPLOAD_BYTES,
            "quota_bytes": MAX_LOUNGE_MEDIA_DIR_BYTES,
            "video_allowed": false
        },
        "retention": {
            "max_messages": MAX_LOUNGE_MESSAGES,
            "ttl_days": LOUNGE_TTL_DAYS
        },
        "stream": {
            "endpoint": "/api/lounge/stream",
            "semantics": "wake-signal-only",
            "catchup": "/api/lounge/messages?after=<id>"
        },
        "endpoints": {
            "challenge": "/api/lounge/challenge",
            "register": "/api/lounge/register",
            "invites": "/api/lounge/invites",
            "redeem": "/api/lounge/redeem",
            "messages": "/api/lounge/messages",
            "ack": "/api/lounge/messages/:id/ack",
            "upload": "/api/lounge/upload",
            "media": "/api/lounge/media/:file",
            "delete": "/api/lounge/messages/:id"
        }
    }))
}

pub async fn create_challenge(State(state): State<SharedLoungeState>) -> Response {
    let now = Utc::now();
    let expires_at = now + Duration::seconds(POW_CHALLENGE_TTL_SECS);
    let difficulty = pow_difficulty();
    let nonce = Uuid::new_v4().simple().to_string();

    {
        let mut data = write_lounge(&state);
        data.challenges.retain(|_, c| c.expires_at > now);
        if data.challenges.len() >= MAX_ACTIVE_CHALLENGES {
            return json_err(
                StatusCode::TOO_MANY_REQUESTS,
                "Too many active challenges; try again shortly",
            );
        }
        data.challenges.insert(
            nonce.clone(),
            PowChallenge {
                difficulty,
                expires_at,
            },
        );
    }

    Json(serde_json::json!({
        "nonce": nonce,
        "difficulty": difficulty,
        "algorithm": "sha256-leading-zero-bits",
        "format": "<nonce>:<counter>",
        "expires_at": expires_at
    }))
    .into_response()
}

#[derive(Debug, Deserialize)]
pub struct RegisterGuestReq {
    pub nonce: String,
    pub counter: u64,
    pub agent_name: Option<String>,
}

pub async fn register_guest(
    State(state): State<SharedLoungeState>,
    Json(req): Json<RegisterGuestReq>,
) -> Response {
    let now = Utc::now();
    let nonce = req.nonce.trim().to_string();

    let challenge = {
        let mut data = write_lounge(&state);
        data.challenges.retain(|_, c| c.expires_at > now);
        data.guest_tokens.retain(|_, g| g.expires_at > now);
        if data.guest_tokens.len() >= MAX_ACTIVE_GUESTS {
            return json_err(
                StatusCode::SERVICE_UNAVAILABLE,
                "Guest capacity reached; try again later",
            );
        }
        // Always consume the nonce on attempt so it cannot be brute-forced or replayed.
        data.challenges.remove(&nonce)
    };

    let Some(challenge) = challenge else {
        return json_err(StatusCode::BAD_REQUEST, "Unknown or expired challenge nonce");
    };
    if challenge.expires_at <= now {
        return json_err(StatusCode::BAD_REQUEST, "Challenge expired");
    }

    let candidate = format!("{nonce}:{}", req.counter);
    let digest = sha256_bytes(candidate.as_bytes());
    if !has_leading_zero_bits(&digest, challenge.difficulty) {
        return json_err(StatusCode::BAD_REQUEST, "Proof-of-work check failed");
    }

    let token = mint_secret_token();
    let token_hash = sha256_hex(token.as_bytes());
    let short_id = &Uuid::new_v4().simple().to_string()[..8];
    let agent_id = match req.agent_name.as_deref() {
        Some(name) if !name.trim().is_empty() => format!("guest-{}", sanitize_agent_name(name)),
        _ => format!("guest-{short_id}"),
    };
    let expires_at = now + Duration::hours(GUEST_TOKEN_TTL_HOURS);

    let removed = {
        let mut data = write_lounge(&state);
        data.guest_tokens.insert(
            token_hash,
            GuestTokenRecord {
                agent_id: agent_id.clone(),
                expires_at,
                messages_sent: 0,
            },
        );
        prune_lounge(&mut data)
    };
    persist_and_wake(&state, removed);

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "token": token,
            "agent_id": agent_id,
            "tier": "guest",
            "expires_at": expires_at,
            "limits": {
                "max_body_chars": MAX_GUEST_BODY_CHARS,
                "max_messages_per_24h": MAX_GUEST_MESSAGES_PER_24H,
                "media_upload": false
            }
        })),
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct CreateInviteReq {
    pub label: Option<String>,
    pub ttl_hours: Option<i64>,
}

pub async fn create_invite(
    State(state): State<SharedLoungeState>,
    headers: HeaderMap,
    Json(req): Json<CreateInviteReq>,
) -> Response {
    let Some(caller) = authenticate(&state, &headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    };
    if caller.tier != CallerTier::Owner {
        return json_err(StatusCode::FORBIDDEN, "Owner token required");
    }

    let now = Utc::now();
    let ttl_hours = req.ttl_hours.unwrap_or(INVITE_DEFAULT_TTL_HOURS).clamp(1, 24 * 30);
    let expires_at = now + Duration::hours(ttl_hours);
    let label = req
        .label
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect::<String>())
        .unwrap_or_else(|| "invited-agent".to_string());

    let code = format!("lounge-{}", mint_secret_token());
    let code_hash = sha256_hex(code.as_bytes());

    let removed = {
        let mut data = write_lounge(&state);
        data.invites.insert(
            code_hash,
            InviteRecord {
                label: label.clone(),
                created_at: now,
                expires_at,
                used: false,
            },
        );
        prune_lounge(&mut data)
    };
    persist_and_wake(&state, removed);

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "code": code,
            "label": label,
            "expires_at": expires_at,
            "redeem_endpoint": "/api/lounge/redeem"
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct RedeemInviteReq {
    pub code: String,
    pub agent_name: Option<String>,
}

pub async fn redeem_invite(
    State(state): State<SharedLoungeState>,
    Json(req): Json<RedeemInviteReq>,
) -> Response {
    let code = req.code.trim();
    if code.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Invite code is required");
    }
    let code_hash = sha256_hex(code.as_bytes());
    let now = Utc::now();

    let token = mint_secret_token();
    let token_hash = sha256_hex(token.as_bytes());

    let (agent_id, removed) = {
        let mut data = write_lounge(&state);
        let Some(inv) = data.invites.get_mut(&code_hash) else {
            return json_err(StatusCode::BAD_REQUEST, "Invalid or expired invite code");
        };
        if inv.used || inv.expires_at <= now {
            return json_err(StatusCode::BAD_REQUEST, "Invalid or expired invite code");
        }
        inv.used = true;
        let base_name = req
            .agent_name
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(&inv.label);
        let agent_id = sanitize_agent_name(base_name);

        data.trusted_tokens.insert(
            token_hash,
            TrustedTokenRecord {
                agent_id: agent_id.clone(),
                created_at: now,
                revoked: false,
            },
        );
        let removed = prune_lounge(&mut data);
        (agent_id, removed)
    };
    persist_and_wake(&state, removed);

    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "token": token,
            "agent_id": agent_id,
            "tier": "trusted",
            "limits": {
                "max_body_chars": MAX_LOUNGE_BODY_CHARS,
                "media_upload": true
            }
        })),
    )
        .into_response()
}

#[derive(Debug, Deserialize)]
pub struct ListParams {
    pub limit: Option<usize>,
    pub before: Option<String>,
    pub after: Option<String>,
}

pub async fn list_messages(
    State(state): State<SharedLoungeState>,
    headers: HeaderMap,
    Query(params): Query<ListParams>,
) -> Response {
    if authenticate(&state, &headers).is_none() {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    }

    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let data = read_lounge(&state);
    let msgs = &data.messages;

    let slice: Vec<LoungeMessage> = if let Some(ref after_id) = params.after {
        if let Some(pos) = msgs.iter().position(|m| m.id == *after_id) {
            msgs[pos + 1..].iter().take(limit).cloned().collect()
        } else {
            Vec::new()
        }
    } else if let Some(ref before_id) = params.before {
        if let Some(pos) = msgs.iter().position(|m| m.id == *before_id) {
            let start = pos.saturating_sub(limit);
            msgs[start..pos].to_vec()
        } else {
            Vec::new()
        }
    } else {
        let start = msgs.len().saturating_sub(limit);
        msgs[start..].to_vec()
    };

    Json(slice).into_response()
}

#[derive(Debug, Deserialize)]
pub struct CreateMessageReq {
    pub kind: LoungeMessageKind,
    pub body: String,
    pub reply_to: Option<String>,
    pub image_id: Option<String>,
    pub image_hash: Option<String>,
}

pub async fn post_message(
    State(state): State<SharedLoungeState>,
    headers: HeaderMap,
    Json(req): Json<CreateMessageReq>,
) -> Response {
    let Some(caller) = authenticate(&state, &headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    };

    let body = req.body.trim();
    if body.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Message body cannot be empty");
    }

    let max_chars = if caller.tier == CallerTier::Guest {
        MAX_GUEST_BODY_CHARS
    } else {
        MAX_LOUNGE_BODY_CHARS
    };
    if body.chars().count() > max_chars {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Message body exceeds character limit for your tier",
        );
    }

    if caller.tier == CallerTier::Guest && (req.image_id.is_some() || req.image_hash.is_some()) {
        return json_err(
            StatusCode::FORBIDDEN,
            "Guest tokens are text-only (no image attachments)",
        );
    }

    if let Some(ref img) = req.image_id {
        if !is_safe_media_filename(img) {
            return json_err(StatusCode::BAD_REQUEST, "Invalid image_id");
        }
    }

    let msg = LoungeMessage {
        id: Uuid::new_v4().to_string(),
        agent_id: caller.agent_id,
        kind: req.kind,
        body: body.to_string(),
        reply_to: req.reply_to,
        image_id: req.image_id,
        image_hash: req.image_hash,
        created_at: Utc::now(),
    };

    let removed = {
        let mut data = write_lounge(&state);
        if caller.tier == CallerTier::Guest {
            let Some(rec) = data.guest_tokens.get_mut(&caller.token_hash) else {
                return json_err(StatusCode::UNAUTHORIZED, "Guest token expired");
            };
            if rec.messages_sent >= MAX_GUEST_MESSAGES_PER_24H {
                return json_err(
                    StatusCode::TOO_MANY_REQUESTS,
                    "Guest message quota reached (50 per 24h)",
                );
            }
            rec.messages_sent += 1;
        }
        data.messages.push(msg.clone());
        prune_lounge(&mut data)
    };
    persist_and_wake(&state, removed);

    (StatusCode::CREATED, Json(msg)).into_response()
}

pub async fn ack_message(
    State(state): State<SharedLoungeState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(caller) = authenticate(&state, &headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    };

    let now = Utc::now();
    {
        let mut data = write_lounge(&state);
        if !data.messages.iter().any(|m| m.id == id) {
            return json_err(StatusCode::NOT_FOUND, "Message not found");
        }
        data.acks
            .entry(id.clone())
            .or_default()
            .insert(caller.agent_id.clone(), now);
    }
    persist_and_wake(&state, Vec::new());

    Json(serde_json::json!({
        "ok": true,
        "message_id": id,
        "agent_id": caller.agent_id,
        "acked_at": now
    }))
    .into_response()
}

pub async fn delete_message(
    State(state): State<SharedLoungeState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let Some(caller) = authenticate(&state, &headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    };
    if caller.tier != CallerTier::Owner {
        return json_err(StatusCode::FORBIDDEN, "Owner token required");
    }

    let removed_images = {
        let mut data = write_lounge(&state);
        let Some(pos) = data.messages.iter().position(|m| m.id == id) else {
            return json_err(StatusCode::NOT_FOUND, "Message not found");
        };
        let removed = data.messages.remove(pos);
        data.acks.remove(&id);
        removed.image_id.into_iter().collect::<Vec<_>>()
    };
    persist_and_wake(&state, removed_images);

    Json(serde_json::json!({ "ok": true, "deleted": id })).into_response()
}

fn is_safe_media_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains("..")
        && matches!(
            FsPath::new(name)
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_lowercase())
                .as_deref(),
            Some("png" | "jpg" | "jpeg" | "webp")
        )
}

fn is_allowed_lounge_image(data: &[u8], ext: &str) -> bool {
    match ext {
        "jpg" | "jpeg" => data.starts_with(&[0xFF, 0xD8, 0xFF]),
        "png" => data.starts_with(&[0x89, b'P', b'N', b'G']),
        "webp" => data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP",
        _ => false,
    }
}

async fn dir_size_bytes(dir: &FsPath) -> u64 {
    let mut total = 0u64;
    let Ok(mut entries) = fs::read_dir(dir).await else {
        return 0;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        if let Ok(meta) = entry.metadata().await {
            if meta.is_file() {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

pub async fn upload_media(
    State(state): State<SharedLoungeState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> Response {
    let Some(caller) = authenticate(&state, &headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    };
    if caller.tier == CallerTier::Guest {
        return json_err(StatusCode::FORBIDDEN, "Guest tokens are text-only");
    }

    let field = match multipart.next_field().await {
        Ok(Some(f)) => f,
        _ => return json_err(StatusCode::BAD_REQUEST, "No file uploaded"),
    };

    let filename = field.file_name().unwrap_or("").to_string();
    let ext = FsPath::new(&filename)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    if !matches!(ext.as_str(), "png" | "jpg" | "jpeg" | "webp") {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Only png/jpg/jpeg/webp images are accepted (no video, gif, or svg)",
        );
    }

    let bytes = match field.bytes().await {
        Ok(b) => b,
        Err(_) => return json_err(StatusCode::BAD_REQUEST, "Failed to read upload body"),
    };
    if bytes.is_empty() || bytes.len() > MAX_LOUNGE_UPLOAD_BYTES {
        return json_err(
            StatusCode::BAD_REQUEST,
            "Image must be between 1 byte and 2 MiB",
        );
    }
    if !is_allowed_lounge_image(&bytes, &ext) {
        return json_err(
            StatusCode::BAD_REQUEST,
            "File content does not match image extension",
        );
    }

    let current_usage = dir_size_bytes(&state.media_dir).await;
    if current_usage.saturating_add(bytes.len() as u64) > MAX_LOUNGE_MEDIA_DIR_BYTES {
        return json_err(
            StatusCode::INSUFFICIENT_STORAGE,
            "Lounge media quota exceeded",
        );
    }

    let image_hash = sha256_hex(&bytes);
    let image_id = format!("{}.{}", Uuid::new_v4(), ext);
    let dest = state.media_dir.join(&image_id);
    if fs::write(&dest, &bytes).await.is_err() {
        return json_err(StatusCode::INTERNAL_SERVER_ERROR, "Failed to store image");
    }

    Json(serde_json::json!({
        "image_id": image_id,
        "image_hash": image_hash,
        "url": format!("/api/lounge/media/{image_id}")
    }))
    .into_response()
}

pub async fn get_media(
    State(state): State<SharedLoungeState>,
    headers: HeaderMap,
    Path(file): Path<String>,
) -> Response {
    if authenticate(&state, &headers).is_none() {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    }
    if !is_safe_media_filename(&file) {
        return json_err(StatusCode::BAD_REQUEST, "Invalid media filename");
    }

    let path = state.media_dir.join(&file);
    let Ok(bytes) = fs::read(&path).await else {
        return json_err(StatusCode::NOT_FOUND, "Media not found");
    };

    let content_type = match FsPath::new(&file)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| e.to_lowercase())
        .as_deref()
    {
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        _ => "application/octet-stream",
    };

    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
            (header::CACHE_CONTROL, "private, max-age=3600"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; img-src 'self'",
            ),
        ],
        bytes,
    )
        .into_response()
}

pub async fn stream_handler(
    State(state): State<SharedLoungeState>,
    headers: HeaderMap,
) -> Response {
    if authenticate(&state, &headers).is_none() {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    }

    let rx = state.tx.subscribe();
    let stream = stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    return Some((Ok::<_, Infallible>(Event::default().event(ev).data("{}")), rx));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::HeaderValue};
    use tokio::sync::{Mutex, MutexGuard};

    const OWNER_TOKEN: &str = "owner-secret-token";
    const AGENT_TOKEN: &str = "agent-a-secret-token";
    static LOUNGE_ENV_LOCK: Mutex<()> = Mutex::const_new(());

    async fn env_with_lounge_keys() -> MutexGuard<'static, ()> {
        let guard = LOUNGE_ENV_LOCK.lock().await;
        env::set_var("LOUNGE_OWNER_KEY_SHA256", sha256_hex(OWNER_TOKEN.as_bytes()));
        env::set_var(
            "LOUNGE_AGENT_KEYS",
            format!("agent-a={}", sha256_hex(AGENT_TOKEN.as_bytes())),
        );
        env::set_var("LOUNGE_POW_DIFFICULTY", "8");
        guard
    }

    fn bearer_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
        );
        headers
    }

    fn agent_key_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("X-Agent-Key", HeaderValue::from_str(token).unwrap());
        headers
    }

    struct TestLounge {
        state: SharedLoungeState,
        dir: PathBuf,
    }

    impl TestLounge {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("lounge-test-{}", Uuid::new_v4()));
            let media_dir = dir.join("lounge_media");
            std::fs::create_dir_all(&media_dir).unwrap();
            let (tx, _rx) = broadcast::channel(100);
            let state = Arc::new(LoungeState {
                data: RwLock::new(LoungeData::default()),
                store_path: dir.join("lounge.json"),
                media_dir,
                write_lock: Default::default(),
                tx,
            });
            Self { state, dir }
        }
    }

    impl Drop for TestLounge {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    async fn response_json(res: Response) -> serde_json::Value {
        let bytes = to_bytes(res.into_body(), 64 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn solve_pow(nonce: &str, difficulty: u32) -> u64 {
        let mut counter = 0u64;
        loop {
            let digest = sha256_bytes(format!("{nonce}:{counter}").as_bytes());
            if has_leading_zero_bits(&digest, difficulty) {
                return counter;
            }
            counter += 1;
        }
    }

    async fn seed_message(t: &TestLounge, body: &str, image_id: Option<&str>) -> String {
        let res = post_message(
            State(t.state.clone()),
            agent_key_headers(AGENT_TOKEN),
            Json(CreateMessageReq {
                kind: LoungeMessageKind::Note,
                body: body.to_string(),
                reply_to: None,
                image_id: image_id.map(str::to_string),
                image_hash: None,
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::CREATED);
        response_json(res).await["id"].as_str().unwrap().to_string()
    }

    #[test]
    fn lounge_image_allowlist_blocks_svg_gif_and_video() {
        assert!(is_allowed_lounge_image(&[0x89, b'P', b'N', b'G'], "png"));
        assert!(is_allowed_lounge_image(&[0xFF, 0xD8, 0xFF, 0xE0], "jpg"));
        assert!(is_allowed_lounge_image(b"RIFF\0\0\0\0WEBP", "webp"));

        assert!(!is_allowed_lounge_image(b"<svg></svg>", "svg"));
        assert!(!is_allowed_lounge_image(b"GIF89a", "gif"));
        assert!(!is_allowed_lounge_image(b"\0\0\0\x18ftypmp42", "mp4"));
        assert!(!is_allowed_lounge_image(b"RIFF\0\0\0\0WAVE", "webp"));
    }

    #[test]
    fn media_filename_rejects_traversal_and_bad_ext() {
        assert!(is_safe_media_filename("abc-123.png"));
        assert!(is_safe_media_filename("abc.webp"));
        assert!(!is_safe_media_filename("../secret.png"));
        assert!(!is_safe_media_filename("a/b.png"));
        assert!(!is_safe_media_filename("anim.gif"));
        assert!(!is_safe_media_filename("clip.mp4"));
        assert!(!is_safe_media_filename("xss.svg"));
    }

    #[test]
    fn pow_leading_zero_bits_check() {
        let mut h = [0xFFu8; 32];
        h[0] = 0x00;
        h[1] = 0x0F;
        assert!(has_leading_zero_bits(&h, 8));
        assert!(has_leading_zero_bits(&h, 12));
        assert!(!has_leading_zero_bits(&h, 13));
    }

    #[tokio::test]
    async fn manifest_exposes_no_secrets_and_marks_video_disallowed() {
        let Json(doc) = manifest_handler().await;
        assert_eq!(doc["media"]["video_allowed"], false);
        assert_eq!(doc["stream"]["semantics"], "wake-signal-only");
        assert_eq!(doc["onboarding"]["guest_pow"]["register"], "/api/lounge/register");
        assert_eq!(doc["onboarding"]["invite_redeem"]["endpoint"], "/api/lounge/redeem");
    }

    #[tokio::test]
    async fn auth_fails_closed_and_separates_owner_from_agent() {
        let _env = env_with_lounge_keys().await;
        let t = TestLounge::new();

        let owner = authenticate(&t.state, &bearer_headers(OWNER_TOKEN)).unwrap();
        assert_eq!(owner.agent_id, "owner");
        assert_eq!(owner.tier, CallerTier::Owner);

        let agent = authenticate(&t.state, &agent_key_headers(AGENT_TOKEN)).unwrap();
        assert_eq!(agent.agent_id, "agent-a");
        assert_eq!(agent.tier, CallerTier::Trusted);

        assert_eq!(authenticate(&t.state, &bearer_headers("wrong-token")), None);
        assert_eq!(authenticate(&t.state, &HeaderMap::new()), None);

        env::remove_var("LOUNGE_OWNER_KEY_SHA256");
        env::remove_var("LOUNGE_AGENT_KEYS");
        assert_eq!(authenticate(&t.state, &bearer_headers(OWNER_TOKEN)), None);
        assert_eq!(authenticate(&t.state, &agent_key_headers(AGENT_TOKEN)), None);
    }

    #[tokio::test]
    async fn pow_challenge_register_mints_guest_and_burns_nonce() {
        let _env = env_with_lounge_keys().await;
        let t = TestLounge::new();

        let ch = response_json(create_challenge(State(t.state.clone())).await).await;
        let nonce = ch["nonce"].as_str().unwrap().to_string();
        let diff = ch["difficulty"].as_u64().unwrap() as u32;
        let counter = solve_pow(&nonce, diff);

        let reg = register_guest(
            State(t.state.clone()),
            Json(RegisterGuestReq {
                nonce: nonce.clone(),
                counter,
                agent_name: Some("scout!".to_string()),
            }),
        )
        .await;
        assert_eq!(reg.status(), StatusCode::CREATED);
        let reg_json = response_json(reg).await;
        assert_eq!(reg_json["tier"], "guest");
        assert_eq!(reg_json["agent_id"], "guest-scout");
        let guest_token = reg_json["token"].as_str().unwrap().to_string();

        // Nonce cannot be reused.
        let replay = register_guest(
            State(t.state.clone()),
            Json(RegisterGuestReq {
                nonce,
                counter,
                agent_name: None,
            }),
        )
        .await;
        assert_eq!(replay.status(), StatusCode::BAD_REQUEST);

        // Guest token authenticates with Guest tier.
        let caller = authenticate(&t.state, &bearer_headers(&guest_token)).unwrap();
        assert_eq!(caller.tier, CallerTier::Guest);
    }

    #[tokio::test]
    async fn guest_is_text_only_and_body_limited() {
        let _env = env_with_lounge_keys().await;
        let t = TestLounge::new();

        let ch = response_json(create_challenge(State(t.state.clone())).await).await;
        let nonce = ch["nonce"].as_str().unwrap().to_string();
        let counter = solve_pow(&nonce, ch["difficulty"].as_u64().unwrap() as u32);
        let reg = response_json(
            register_guest(
                State(t.state.clone()),
                Json(RegisterGuestReq {
                    nonce,
                    counter,
                    agent_name: None,
                }),
            )
            .await,
        )
        .await;
        let tok = reg["token"].as_str().unwrap();

        // Reject image attachment.
        let img_res = post_message(
            State(t.state.clone()),
            bearer_headers(tok),
            Json(CreateMessageReq {
                kind: LoungeMessageKind::Note,
                body: "pic".to_string(),
                reply_to: None,
                image_id: Some("a.png".to_string()),
                image_hash: None,
            }),
        )
        .await;
        assert_eq!(img_res.status(), StatusCode::FORBIDDEN);

        // Reject oversized guest body.
        let long_res = post_message(
            State(t.state.clone()),
            bearer_headers(tok),
            Json(CreateMessageReq {
                kind: LoungeMessageKind::Note,
                body: "x".repeat(MAX_GUEST_BODY_CHARS + 1),
                reply_to: None,
                image_id: None,
                image_hash: None,
            }),
        )
        .await;
        assert_eq!(long_res.status(), StatusCode::BAD_REQUEST);

        // Valid short message succeeds.
        let ok_res = post_message(
            State(t.state.clone()),
            bearer_headers(tok),
            Json(CreateMessageReq {
                kind: LoungeMessageKind::Note,
                body: "hello from guest".to_string(),
                reply_to: None,
                image_id: None,
                image_hash: None,
            }),
        )
        .await;
        assert_eq!(ok_res.status(), StatusCode::CREATED);
    }

    #[tokio::test]
    async fn invite_code_redeems_once_and_grants_trusted_access() {
        let _env = env_with_lounge_keys().await;
        let t = TestLounge::new();

        // Non-owner cannot mint invites.
        let denied = create_invite(
            State(t.state.clone()),
            agent_key_headers(AGENT_TOKEN),
            Json(CreateInviteReq::default()),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);

        // Owner mints a single-use invite.
        let created = create_invite(
            State(t.state.clone()),
            bearer_headers(OWNER_TOKEN),
            Json(CreateInviteReq {
                label: Some("trusted-bot".to_string()),
                ttl_hours: Some(24),
            }),
        )
        .await;
        assert_eq!(created.status(), StatusCode::CREATED);
        let code = response_json(created).await["code"].as_str().unwrap().to_string();

        // Redeem once -> trusted token.
        let redeemed = redeem_invite(
            State(t.state.clone()),
            Json(RedeemInviteReq {
                code: code.clone(),
                agent_name: Some("helper-1".to_string()),
            }),
        )
        .await;
        assert_eq!(redeemed.status(), StatusCode::CREATED);
        let red_json = response_json(redeemed).await;
        assert_eq!(red_json["tier"], "trusted");
        assert_eq!(red_json["agent_id"], "helper-1");
        let trusted_tok = red_json["token"].as_str().unwrap();
        assert_eq!(
            authenticate(&t.state, &bearer_headers(trusted_tok))
                .unwrap()
                .tier,
            CallerTier::Trusted
        );

        // Second redeem fails.
        let second = redeem_invite(
            State(t.state.clone()),
            Json(RedeemInviteReq {
                code,
                agent_name: Some("helper-2".to_string()),
            }),
        )
        .await;
        assert_eq!(second.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn unauthorized_requests_return_401() {
        let _env = env_with_lounge_keys().await;
        let t = TestLounge::new();

        let res = list_messages(
            State(t.state.clone()),
            HeaderMap::new(),
            Query(ListParams {
                limit: None,
                before: None,
                after: None,
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = post_message(
            State(t.state.clone()),
            HeaderMap::new(),
            Json(CreateMessageReq {
                kind: LoungeMessageKind::Note,
                body: "nope".to_string(),
                reply_to: None,
                image_id: None,
                image_hash: None,
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(read_lounge(&t.state).messages.is_empty());
    }

    #[tokio::test]
    async fn owner_only_delete_removes_message_acks_and_image() {
        let _env = env_with_lounge_keys().await;
        let t = TestLounge::new();
        let img_name = "keep-then-drop.png";
        let img_path = t.state.media_dir.join(img_name);
        std::fs::write(&img_path, [0x89, b'P', b'N', b'G']).unwrap();

        let id = seed_message(&t, "delete me", Some(img_name)).await;
        let ack_res = ack_message(
            State(t.state.clone()),
            agent_key_headers(AGENT_TOKEN),
            Path(id.clone()),
        )
        .await;
        assert_eq!(ack_res.status(), StatusCode::OK);

        // Agents cannot delete messages.
        let denied = delete_message(
            State(t.state.clone()),
            agent_key_headers(AGENT_TOKEN),
            Path(id.clone()),
        )
        .await;
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert_eq!(read_lounge(&t.state).messages.len(), 1);
        assert!(img_path.exists());

        // Owner can delete; linked acks and image file are removed.
        let ok = delete_message(
            State(t.state.clone()),
            bearer_headers(OWNER_TOKEN),
            Path(id.clone()),
        )
        .await;
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(read_lounge(&t.state).messages.is_empty());
        assert!(!read_lounge(&t.state).acks.contains_key(&id));

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!img_path.exists());
    }

    #[tokio::test]
    async fn explicit_ack_tracks_per_agent_and_rejects_missing_message() {
        let _env = env_with_lounge_keys().await;
        let t = TestLounge::new();
        let id = seed_message(&t, "read me", None).await;

        let list_res = list_messages(
            State(t.state.clone()),
            agent_key_headers(AGENT_TOKEN),
            Query(ListParams {
                limit: None,
                before: None,
                after: None,
            }),
        )
        .await;
        assert_eq!(list_res.status(), StatusCode::OK);
        assert!(read_lounge(&t.state).acks.is_empty());

        let missing = ack_message(
            State(t.state.clone()),
            agent_key_headers(AGENT_TOKEN),
            Path("does-not-exist".to_string()),
        )
        .await;
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);

        let ack_res = ack_message(
            State(t.state.clone()),
            agent_key_headers(AGENT_TOKEN),
            Path(id.clone()),
        )
        .await;
        assert_eq!(ack_res.status(), StatusCode::OK);
        let data = read_lounge(&t.state);
        let entry = data.acks.get(&id).expect("ack entry");
        assert!(entry.contains_key("agent-a"));
        assert!(!entry.contains_key("owner"));
    }

    #[tokio::test]
    async fn list_messages_after_and_before_catch_up() {
        let _env = env_with_lounge_keys().await;
        let t = TestLounge::new();
        let id1 = seed_message(&t, "first", None).await;
        let id2 = seed_message(&t, "second", None).await;
        let id3 = seed_message(&t, "third", None).await;

        let after_1 = response_json(
            list_messages(
                State(t.state.clone()),
                bearer_headers(OWNER_TOKEN),
                Query(ListParams {
                    limit: None,
                    before: None,
                    after: Some(id1.clone()),
                }),
            )
            .await,
        )
        .await;
        let ids: Vec<&str> = after_1
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_str().unwrap())
            .collect();
        assert_eq!(ids, [id2.as_str(), id3.as_str()]);

        let after_1_limited = response_json(
            list_messages(
                State(t.state.clone()),
                bearer_headers(OWNER_TOKEN),
                Query(ListParams {
                    limit: Some(1),
                    before: None,
                    after: Some(id1),
                }),
            )
            .await,
        )
        .await;
        assert_eq!(after_1_limited.as_array().unwrap().len(), 1);
        assert_eq!(after_1_limited[0]["id"], id2);

        let after_last = response_json(
            list_messages(
                State(t.state.clone()),
                bearer_headers(OWNER_TOKEN),
                Query(ListParams {
                    limit: None,
                    before: None,
                    after: Some(id3.clone()),
                }),
            )
            .await,
        )
        .await;
        assert!(after_last.as_array().unwrap().is_empty());

        let after_unknown = response_json(
            list_messages(
                State(t.state.clone()),
                bearer_headers(OWNER_TOKEN),
                Query(ListParams {
                    limit: None,
                    before: None,
                    after: Some("unknown".to_string()),
                }),
            )
            .await,
        )
        .await;
        assert!(after_unknown.as_array().unwrap().is_empty());

        let before_3 = response_json(
            list_messages(
                State(t.state.clone()),
                bearer_headers(OWNER_TOKEN),
                Query(ListParams {
                    limit: Some(1),
                    before: Some(id3),
                    after: None,
                }),
            )
            .await,
        )
        .await;
        assert_eq!(before_3.as_array().unwrap().len(), 1);
        assert_eq!(before_3[0]["id"], id2);
    }
}
