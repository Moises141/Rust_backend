use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    env,
    path::PathBuf,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};
use tokio::{fs, sync::broadcast};

// DECISIONS — do not reintroduce without discussion:
// - Profile fields (name, handle, bio, email, phone) are STATIC: set once
//   at startup via Default/config, not editable through /cmd or
//   /webhook/rcs. Only posts (post/pin/clear/attach) and the avatar are
//   dynamic.
// - No pre-clear/incremental backups: box is resource-constrained, extra
//   fs writes are unwanted overhead.
// - Snapshot writes always run via an async task, never synchronously on
//   the lock-holding thread — don't add a sync write inside a
//   `data.write()` guard.
// - Expired posts and old inbound_logs are pruned in-place on every
//   mutating request, not just filtered at read time — otherwise
//   snapshot.json and memory usage grow without bound on a box that
//   never restarts. See prune_state().
// - RwLock accessors below recover from poisoning instead of panicking on
//   .unwrap(): a single panicking handler should not permanently kill
//   every future request on an unattended server.
// - likes/replies/dislikes on feed responses are computed from
//   reactions/comments at read time so counters cannot drift.
// - Uploaded images live under DATA_DIR/media, served at /media/, max 5 MiB,
//   image extensions only (jpg/png/gif/webp/svg).

pub const MAX_INBOUND_LOGS: usize = 200;
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Hard ceiling for a single uploaded image (5 MiB).
pub const MAX_UPLOAD_BYTES: usize = 5 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Profile {
    pub display_name: String,
    pub handle: String,
    pub bio: String,
    pub avatar_url: String,
    pub email: String,
    pub phone: String,
    pub posts_count: u64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Post {
    pub id: String,
    pub author: String,
    pub handle: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub pinned: bool,
    /// When true the post is kept in the snapshot but hidden from the
    /// public feed. Archived posts are never pruned by expiration.
    #[serde(default)]
    pub archived: bool,
    pub tags: Vec<String>,
    pub likes: u64,
    pub replies: u64,
    pub reposts: u64,
    pub image_url: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct InboundLog {
    pub timestamp: DateTime<Utc>,
    pub raw_command: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Account {
    pub id: String,
    pub display_name: String,
    pub password_hash: String,
    pub recovery_hash: Option<String>,
    pub created_at: DateTime<Utc>,
    /// Public avatar for this user. http(s) or /assets/ only — see
    /// auth::is_safe_avatar_url.
    #[serde(default)]
    pub avatar_url: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Session {
    pub token_hash: String,
    pub account_id: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReactionKind {
    Like,
    Dislike,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Reaction {
    pub account_id: String,
    pub post_id: String,
    pub kind: ReactionKind,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Comment {
    pub id: String,
    pub account_id: String,
    pub display_name: String,
    #[serde(default)]
    pub avatar_url: String,
    pub post_id: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct AppStateData {
    pub profile: Profile,
    pub posts: Vec<Post>,
    pub inbound_logs: Vec<InboundLog>,
    #[serde(default)]
    pub accounts: Vec<Account>,
    #[serde(default)]
    pub sessions: Vec<Session>,
    #[serde(default)]
    pub reactions: Vec<Reaction>,
    #[serde(default)]
    pub comments: Vec<Comment>,
    #[serde(default = "default_signup_enabled")]
    pub signup_enabled: bool,
}

fn default_signup_enabled() -> bool {
    true
}

impl Default for AppStateData {
    fn default() -> Self {
        let signup_enabled = env::var("SIGNUP_ENABLED")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(true);

        Self {
            profile: Profile {
                display_name: "Mb_enterprise".into(),
                handle: "@mbenterprise".into(),
                bio: "Want real reviews, instead of ai generated slop. Want to help real small business and creators? Or maybe just to look at unbiased reviews on a service or product?".into(),
                avatar_url: "/assets/pfp.png".into(),
                email: "contact@mbenterprise.us".into(),
                phone: "+1(951-292-1837)".into(),
                posts_count: 0,
            },
            posts: vec![],
            inbound_logs: vec![],
            accounts: vec![],
            sessions: vec![],
            reactions: vec![],
            comments: vec![],
            signup_enabled,
        }
    }
}

pub struct AppState {
    pub data: RwLock<AppStateData>,
    pub snapshot_path: PathBuf,
    /// Directory where uploaded images are stored and served from `/media`.
    pub media_dir: PathBuf,
    pub tx: broadcast::Sender<String>,
}

pub type SharedState = Arc<AppState>;

pub fn read_state(state: &AppState) -> RwLockReadGuard<'_, AppStateData> {
    state.data.read().unwrap_or_else(|e| e.into_inner())
}

pub fn write_state(state: &AppState) -> RwLockWriteGuard<'_, AppStateData> {
    state.data.write().unwrap_or_else(|e| e.into_inner())
}

pub async fn load_snapshot(path: &PathBuf) -> Option<AppStateData> {
    let content = fs::read_to_string(path).await.ok()?;
    serde_json::from_str(&content).ok()
}

pub async fn save_snapshot(data: AppStateData, path: PathBuf) {
    if let Ok(serialized) = serde_json::to_string_pretty(&data) {
        let temp_path = path.with_extension("tmp");
        if fs::write(&temp_path, serialized).await.is_ok() {
            let _ = fs::rename(temp_path, path).await;
        }
    }
}

/// Removes expired non-pinned, non-archived posts, orphaned
/// reactions/comments (any pointing at a post that no longer exists),
/// expired sessions, and caps inbound_logs at MAX_INBOUND_LOGS. Called
/// after every mutating request so neither memory nor snapshot.json
/// grows unbounded. Archived posts are intentionally retained.
pub fn prune_state(data: &mut AppStateData) {
    let now = Utc::now();
    data.posts.retain(|p| {
        p.archived || p.pinned || p.expires_at.map_or(true, |exp| exp > now)
    });

    let post_ids: std::collections::HashSet<_> =
        data.posts.iter().map(|p| p.id.clone()).collect();
    data.reactions.retain(|r| post_ids.contains(&r.post_id));
    data.comments.retain(|c| post_ids.contains(&c.post_id));
    data.sessions.retain(|s| s.expires_at > now);

    if data.inbound_logs.len() > MAX_INBOUND_LOGS {
        let drain_to = data.inbound_logs.len() - MAX_INBOUND_LOGS;
        data.inbound_logs.drain(0..drain_to);
    }
}

/// Clones the current state out from under the lock (call this right
/// after mutating and pruning, then drop the guard) and offloads the
/// snapshot write plus the SSE "update" broadcast to a background task —
/// never blocks the caller on disk I/O.
pub fn persist_and_broadcast(state: &SharedState, data: AppStateData) {
    let path = state.snapshot_path.clone();
    tokio::spawn(async move {
        save_snapshot(data, path).await;
    });
    let _ = state.tx.send("update".to_string());
}
