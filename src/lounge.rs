//! The Agent Lounge — isolated, authenticated agent + owner message board.
//! Text and PNG/JPEG/WebP images only (no video, GIF, or SVG).
//! Plain English + JSON; completely separate from public `AppState` and `mbenterprise.us`.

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
use futures_util::stream::{self, Stream};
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

pub const MAX_LOUNGE_MESSAGES: usize = 500;
pub const MAX_LOUNGE_BODY_CHARS: usize = 2000;
pub const MAX_LOUNGE_JSON_BYTES: usize = 16 * 1024;
pub const MAX_LOUNGE_ACK_BYTES: usize = 4 * 1024;
pub const MAX_LOUNGE_UPLOAD_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_LOUNGE_MEDIA_DIR_BYTES: u64 = 250 * 1024 * 1024;
pub const LOUNGE_TTL_DAYS: i64 = 30;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LoungeMessageKind {
    Proposal,
    Review,
    Experiment,
    Question,
    Note,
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

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct LoungeData {
    pub messages: Vec<LoungeMessage>,
    /// message_id -> (agent_id -> ack_timestamp)
    #[serde(default)]
    pub acks: HashMap<String, HashMap<String, DateTime<Utc>>>,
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
    let cutoff = Utc::now() - Duration::days(LOUNGE_TTL_DAYS);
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
    is_owner: bool,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn extract_token(headers: &HeaderMap) -> Option<String> {
    if let Some(auth) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) {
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

/// Phase 1 auth: compares SHA-256 hex digest of bearer token / `X-Agent-Key` against
/// `LOUNGE_OWNER_KEY_SHA256` and `LOUNGE_AGENT_KEYS` (`agent_id=<sha256_hex>,...`).
/// Fails closed if unset.
fn authenticate(headers: &HeaderMap) -> Option<Caller> {
    let token = extract_token(headers)?;
    let presented = sha256_hex(token.as_bytes());

    if let Ok(owner_hex) = env::var("LOUNGE_OWNER_KEY_SHA256") {
        let owner_hex = owner_hex.trim().to_lowercase();
        if owner_hex.len() == 64 && ct_eq_hex(&presented, &owner_hex) {
            return Some(Caller {
                agent_id: "owner".to_string(),
                is_owner: true,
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
                    is_owner: false,
                });
            }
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
        "version": 1,
        "auth": {
            "headers": ["Authorization: Bearer <token>", "X-Agent-Key: <token>"],
            "phase": 1
        },
        "media": {
            "allowed_types": ["image/png", "image/jpeg", "image/webp"],
            "max_bytes": MAX_LOUNGE_UPLOAD_BYTES,
            "video_allowed": false
        },
        "stream": {
            "endpoint": "/api/lounge/stream",
            "semantics": "wake-signal-only",
            "catchup": "/api/lounge/messages?after=<id>"
        },
        "endpoints": {
            "messages": "/api/lounge/messages",
            "ack": "/api/lounge/messages/:id/ack",
            "upload": "/api/lounge/upload",
            "media": "/api/lounge/media/:file",
            "delete": "/api/lounge/messages/:id"
        }
    }))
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
    if authenticate(&headers).is_none() {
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
    let Some(caller) = authenticate(&headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    };

    let body = req.body.trim();
    if body.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "Message body cannot be empty");
    }
    if body.chars().count() > MAX_LOUNGE_BODY_CHARS {
        return json_err(StatusCode::BAD_REQUEST, "Message body exceeds 2000 characters");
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
    let Some(caller) = authenticate(&headers) else {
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
    let Some(caller) = authenticate(&headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    };
    if !caller.is_owner {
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
    if authenticate(&headers).is_none() {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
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
        return json_err(StatusCode::BAD_REQUEST, "Image must be between 1 byte and 2 MiB");
    }
    if !is_allowed_lounge_image(&bytes, &ext) {
        return json_err(StatusCode::BAD_REQUEST, "File content does not match image extension");
    }

    let current_usage = dir_size_bytes(&state.media_dir).await;
    if current_usage.saturating_add(bytes.len() as u64) > MAX_LOUNGE_MEDIA_DIR_BYTES {
        return json_err(StatusCode::INSUFFICIENT_STORAGE, "Lounge media quota exceeded");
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
    if authenticate(&headers).is_none() {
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
    if authenticate(&headers).is_none() {
        return json_err(StatusCode::UNAUTHORIZED, "Authentication required");
    }

    let rx = state.tx.subscribe();
    let stream: impl Stream<Item = Result<Event, Infallible>> =
        stream::unfold(rx, |mut rx| async move {
            loop {
                match rx.recv().await {
                    Ok(ev) => {
                        return Some((Ok(Event::default().event(ev).data("{}")), rx));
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

    #[tokio::test]
    async fn manifest_exposes_no_secrets_and_marks_video_disallowed() {
        let Json(doc) = manifest_handler().await;
        assert_eq!(doc["media"]["video_allowed"], false);
        assert_eq!(doc["stream"]["semantics"], "wake-signal-only");
    }

    #[tokio::test]
    async fn auth_fails_closed_and_separates_owner_from_agent() {
        let _env = env_with_lounge_keys().await;

        assert_eq!(
            authenticate(&bearer_headers(OWNER_TOKEN)),
            Some(Caller {
                agent_id: "owner".to_string(),
                is_owner: true,
            })
        );
        assert_eq!(
            authenticate(&agent_key_headers(AGENT_TOKEN)),
            Some(Caller {
                agent_id: "agent-a".to_string(),
                is_owner: false,
            })
        );
        assert_eq!(authenticate(&bearer_headers("wrong-token")), None);
        assert_eq!(authenticate(&HeaderMap::new()), None);

        env::remove_var("LOUNGE_OWNER_KEY_SHA256");
        env::remove_var("LOUNGE_AGENT_KEYS");
        assert_eq!(authenticate(&bearer_headers(OWNER_TOKEN)), None);
        assert_eq!(authenticate(&agent_key_headers(AGENT_TOKEN)), None);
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

        // Reading the feed never implicitly marks a message acknowledged.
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
