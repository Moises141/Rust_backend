//! Shared helpers for unit tests. Compiled only under `cargo test`.

use crate::state::{AppState, AppStateData, Post, SharedState};
use axum::http::{HeaderMap, HeaderValue};
use chrono::{DateTime, Utc};
use std::{ops::Deref, path::PathBuf, sync::Arc, sync::RwLock};
use tokio::sync::{broadcast, Mutex, MutexGuard};

pub const TEST_KEY: &str = "test-secret-key";

/// `RCS_SECRET_KEY` is process-wide and tests run in parallel, so every test
/// that depends on it must hold this lock.
static ENV_LOCK: Mutex<()> = Mutex::const_new(());

pub async fn env_with_key() -> MutexGuard<'static, ()> {
    let guard = ENV_LOCK.lock().await;
    std::env::set_var("RCS_SECRET_KEY", TEST_KEY);
    guard
}

pub fn headers_with_key(key: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert("X-API-Key", HeaderValue::from_str(key).unwrap());
    headers
}

/// State backed by a unique temp directory, removed on drop.
pub struct TestState {
    pub state: SharedState,
    pub dir: PathBuf,
}

impl TestState {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("rcs-test-{}", uuid::Uuid::new_v4()));
        let media_dir = dir.join("media");
        std::fs::create_dir_all(&media_dir).unwrap();
        let (tx, _rx) = broadcast::channel(100);
        let state = Arc::new(AppState {
            data: RwLock::new(AppStateData::default()),
            snapshot_path: dir.join("snapshot.json"),
            media_dir,
            tx,
            write_lock: Default::default(),
        });
        Self { state, dir }
    }
}

impl Deref for TestState {
    type Target = SharedState;
    fn deref(&self) -> &SharedState {
        &self.state
    }
}

impl Drop for TestState {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn post(id: &str, expires_at: Option<DateTime<Utc>>) -> Post {
    Post {
        id: id.into(),
        author: "author".into(),
        handle: "@handle".into(),
        body: "body".into(),
        created_at: Utc::now(),
        expires_at,
        pinned: false,
        archived: false,
        tags: vec![],
        image_url: None,
    }
}
