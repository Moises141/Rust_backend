use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard},
};
use tokio::{fs, sync::broadcast, task::JoinHandle};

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
// - Uploaded images live under DATA_DIR/media, served at /media/, max 5 MiB,
//   image extensions only (jpg/png/gif/webp). No SVG: it can carry scripts.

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
    pub image_url: Option<String>,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct InboundLog {
    pub timestamp: DateTime<Utc>,
    pub raw_command: String,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct AppStateData {
    pub profile: Profile,
    pub posts: Vec<Post>,
    pub inbound_logs: Vec<InboundLog>,
}

impl Default for AppStateData {
    fn default() -> Self {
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
        }
    }
}

pub struct AppState {
    pub data: RwLock<AppStateData>,
    pub snapshot_path: PathBuf,
    /// Directory where uploaded images are stored and served from `/media`.
    pub media_dir: PathBuf,
    pub tx: broadcast::Sender<String>,
    /// Serializes snapshot writes so they never share the temp file.
    pub write_lock: tokio::sync::Mutex<()>,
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

/// Removes expired non-pinned, non-archived posts and caps inbound_logs at
/// MAX_INBOUND_LOGS. Called after every mutating request so neither memory
/// nor snapshot.json grows unbounded. Archived posts are intentionally retained.
pub fn prune_state(data: &mut AppStateData) {
    let now = Utc::now();
    data.posts.retain(|p| {
        p.archived || p.pinned || p.expires_at.map_or(true, |exp| exp > now)
    });

    if data.inbound_logs.len() > MAX_INBOUND_LOGS {
        let drain_to = data.inbound_logs.len() - MAX_INBOUND_LOGS;
        data.inbound_logs.drain(0..drain_to);
    }
}

/// Call this after mutating and pruning, once the write guard is dropped.
/// Sends the SSE "update" broadcast and writes the snapshot in a background
/// task, so the caller never blocks on disk I/O. The state is cloned only
/// after `write_lock` is held, so a late-running task can't overwrite newer
/// data with older data.
pub fn persist_and_broadcast(state: &SharedState) -> JoinHandle<()> {
    let task_state = Arc::clone(state);
    let handle = tokio::spawn(async move {
        let _writing = task_state.write_lock.lock().await;
        let data = read_state(&task_state).clone();
        save_snapshot(data, task_state.snapshot_path.clone()).await;
    });
    let _ = state.tx.send("update".to_string());
    handle
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{post, TestState};
    use chrono::Duration;

    #[test]
    fn prune_removes_only_expired_unpinned_unarchived_posts() {
        let past = Some(Utc::now() - Duration::hours(1));
        let future = Some(Utc::now() + Duration::hours(1));

        let mut pinned = post("pinned", past);
        pinned.pinned = true;
        let mut archived = post("archived", past);
        archived.archived = true;

        let mut data = AppStateData::default();
        data.posts = vec![
            post("expired", past),
            post("live", future),
            post("forever", None),
            pinned,
            archived,
        ];
        prune_state(&mut data);

        let ids: Vec<&str> = data.posts.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, ["live", "forever", "pinned", "archived"]);
    }

    #[test]
    fn prune_keeps_the_newest_inbound_logs() {
        let mut data = AppStateData::default();
        data.inbound_logs = (0..MAX_INBOUND_LOGS + 5)
            .map(|i| InboundLog {
                timestamp: Utc::now(),
                raw_command: i.to_string(),
            })
            .collect();
        prune_state(&mut data);

        assert_eq!(data.inbound_logs.len(), MAX_INBOUND_LOGS);
        assert_eq!(data.inbound_logs[0].raw_command, "5");
    }

    #[tokio::test]
    async fn snapshot_round_trips() {
        let t = TestState::new();
        let mut data = AppStateData::default();
        data.posts.push(post("a", None));

        save_snapshot(data, t.snapshot_path.clone()).await;
        let loaded = load_snapshot(&t.snapshot_path).await.expect("snapshot");

        assert_eq!(loaded.posts.len(), 1);
        assert_eq!(loaded.posts[0].id, "a");
        assert!(!t.snapshot_path.with_extension("tmp").exists());
    }

    #[tokio::test]
    async fn missing_or_corrupt_snapshot_loads_as_none() {
        let t = TestState::new();
        assert!(load_snapshot(&t.snapshot_path).await.is_none());

        std::fs::write(&t.snapshot_path, "{ not json").unwrap();
        assert!(load_snapshot(&t.snapshot_path).await.is_none());
    }

    #[test]
    fn snapshot_without_archived_field_still_loads() {
        let mut value = serde_json::to_value(post("old", None)).unwrap();
        value.as_object_mut().unwrap().remove("archived");

        let loaded: Post = serde_json::from_value(value).unwrap();
        assert!(!loaded.archived);
    }
}
