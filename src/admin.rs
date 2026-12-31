use crate::error::err;
use crate::state::{
    persist_and_broadcast, prune_state, read_state, write_state, InboundLog, Post, SharedState,
    MAX_UPLOAD_BYTES,
};
use axum::{
    extract::{Multipart, Query, State},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
    Json,
};
use chrono::{Duration, Utc};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::env;
use std::path::Path;
use subtle::ConstantTimeEq;
use tokio::task::JoinHandle;
use uuid::Uuid;

// DECISIONS — do not reintroduce without discussion:
// - Auth is header-only (X-API-Key), no query-param fallback: query
//   strings get logged by proxies/CDNs and would leak the secret.
// - /api/inbound requires the same X-API-Key as /cmd and /webhook/rcs —
//   it's a raw command log, not a public endpoint.
// - Admin actions (clear/post/pin/unpin/archive/unarchive/attach/avatar/
//   delpost/upload) remain X-API-Key only.
// - pin / unpin operate by post ID. Bare "pin" (no ID) still pins the
//   newest post for backward compatibility.
// - unpin gives a pinned post a fresh 2 days (the default for new posts).
//   Unpinning a post that isn't pinned leaves its expiry alone.
// - archive keeps the post in the snapshot but hides it from the public
//   feed. Archived posts are never pruned by expiration.
// - Media URLs must be http(s), /assets/, or /media/ (uploaded files).
// - Uploaded files live under DATA_DIR/media and are served at /media/.

pub fn is_safe_avatar_url(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://") || url.starts_with("/assets/")
}

/// Same rules as avatars, plus the local /media/ path used by uploads.
pub fn is_safe_media_url(url: &str) -> bool {
    is_safe_avatar_url(url) || url.starts_with("/media/")
}

fn looks_like_url(s: &str) -> bool {
    s.starts_with("http://")
        || s.starts_with("https://")
        || s.starts_with("/assets/")
        || s.starts_with("/media/")
}

pub fn check_auth(headers: &HeaderMap) -> bool {
    let expected = match env::var("RCS_SECRET_KEY") {
        Ok(key) if !key.is_empty() => key,
        _ => {
            tracing::warn!("RCS_SECRET_KEY not set; rejecting request");
            return false;
        }
    };

    let provided = match headers.get("X-API-Key").and_then(|h| h.to_str().ok()) {
        Some(v) => v,
        None => return false,
    };

    let expected_hash = Sha256::digest(expected.as_bytes());
    let provided_hash = Sha256::digest(provided.as_bytes());

    expected_hash.ct_eq(&provided_hash).into()
}

pub async fn health_handler() -> &'static str {
    "OK"
}

pub async fn get_inbound(
    State(state): State<SharedState>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if !check_auth(&headers) {
        return err(StatusCode::UNAUTHORIZED, "Unauthorized");
    }
    let st = read_state(&state);
    Json(st.inbound_logs.clone()).into_response()
}

#[derive(Deserialize)]
pub struct CmdParams {
    c: Option<String>,
}

pub async fn cmd_handler(
    State(state): State<SharedState>,
    headers: HeaderMap,
    Query(params): Query<CmdParams>,
    body: Option<String>,
) -> impl IntoResponse {
    if !check_auth(&headers) {
        return err(StatusCode::UNAUTHORIZED, "Unauthorized");
    }

    let cmd = params.c.or(body).unwrap_or_default().trim().to_string();

    if cmd.is_empty() {
        return err(StatusCode::BAD_REQUEST, "Empty command");
    }

    process_command(state, &cmd).await;
    (StatusCode::OK, "Command processed successfully").into_response()
}

pub async fn rcs_webhook(
    State(state): State<SharedState>,
    headers: HeaderMap,
    body: String,
) -> impl IntoResponse {
    if !check_auth(&headers) {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    process_command(state, &body).await;
    StatusCode::OK.into_response()
}

/// POST /api/admin/upload  (multipart, field name "file")
/// Requires X-API-Key. Saves under DATA_DIR/media and returns { "url": "/media/…" }.
pub async fn upload_handler(
    State(state): State<SharedState>,
    headers: HeaderMap,
    mut multipart: Multipart,
) -> impl IntoResponse {
    if !check_auth(&headers) {
        return err(StatusCode::UNAUTHORIZED, "Unauthorized");
    }

    let mut file_bytes: Option<Vec<u8>> = None;
    let mut original_name = String::new();

    while let Ok(Some(field)) = multipart.next_field().await {
        let name = field.name().unwrap_or("").to_string();
        if name != "file" {
            continue;
        }
        original_name = field
            .file_name()
            .unwrap_or("upload.bin")
            .to_string();
        match field.bytes().await {
            Ok(bytes) => {
                if bytes.len() > MAX_UPLOAD_BYTES {
                    return err(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Image exceeds 5 MiB limit",
                    );
                }
                file_bytes = Some(bytes.to_vec());
            }
            Err(e) => {
                tracing::warn!("multipart read error: {}", e);
                return err(StatusCode::BAD_REQUEST, "Failed to read upload");
            }
        }
        break;
    }

    let Some(data) = file_bytes else {
        return err(StatusCode::BAD_REQUEST, "Missing multipart field \"file\"");
    };

    // Basic content-type / extension whitelist for images only.
    let ext = Path::new(&original_name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    let allowed = ["jpg", "jpeg", "png", "gif", "webp"];
    if !allowed.contains(&ext.as_str()) {
        return err(
            StatusCode::BAD_REQUEST,
            "Only jpg/jpeg/png/gif/webpimages are accepted",
        );
    }

    // Extra sniff: reject obvious non-image payloads even if extension is ok.
    if !is_plausible_image(&data, &ext) {
        return err(StatusCode::BAD_REQUEST, "File content does not look like an image");
    }

    let filename = format!("{}.{}", Uuid::new_v4(), ext);
    let dest = state.media_dir.join(&filename);

    if let Err(e) = tokio::fs::write(&dest, &data).await {
        tracing::error!("Failed to write upload {}: {}", dest.display(), e);
        return err(StatusCode::INTERNAL_SERVER_ERROR, "Failed to store file");
    }

    let url = format!("/media/{}", filename);
    tracing::info!("Uploaded image → {}", url);

    Json(serde_json::json!({ "url": url })).into_response()
}

fn is_plausible_image(data: &[u8], ext: &str) -> bool {
    if data.len() < 4 {
        return false;
    }
    match ext {
        "jpg" | "jpeg" => data[0] == 0xFF && data[1] == 0xD8,
        "png" => data.starts_with(&[0x89, b'P', b'N', b'G']),
        "gif" => data.starts_with(b"GIF8"),
        "webp" => data.len() >= 12 && data.starts_with(b"RIFF") && &data[8..12] == b"WEBP",
        _ => false,
    }
}

async fn process_command(state: SharedState, raw: &str) -> JoinHandle<()> {
   {
        let mut st = write_state(&state);

        st.inbound_logs.push(InboundLog {
            timestamp: Utc::now(),
            raw_command: raw.to_string(),
        });

        let parts: Vec<&str> = raw.split_whitespace().collect();
        if !parts.is_empty() {
            match parts[0].to_lowercase().as_str() {
                "clear" | "reset" => {
                    st.posts.clear();
                    st.profile.posts_count = 0;
                }
                "post" => {
                    // post [duration] [image_url] <body…>
                    // duration = 1d | 2d | 1w | permanent  (default 2d)
                    // image_url is optional; detected by looking like a URL
                    let mut tag = "2d";
                    let mut idx = 1;
                    if parts.len() > 1 && ["1d", "2d", "1w", "permanent"].contains(&parts[1]) {
                        tag = parts[1];
                        idx = 2;
                    }

                    let mut image_url: Option<String> = None;
                    if parts.len() > idx && looks_like_url(parts[idx]) {
                        let candidate = parts[idx];
                        if is_safe_media_url(candidate) {
                            image_url = Some(candidate.to_string());
                        } else {
                            tracing::warn!("Rejected unsafe media URL: {}", candidate);
                        }
                        idx += 1;
                    }

                    let body = parts[idx..].join(" ");
                    let now = Utc::now();
                    let expires_at = match tag {
                        "1d" => Some(now + Duration::days(1)),
                        "2d" => Some(now + Duration::days(2)),
                        "1w" => Some(now + Duration::weeks(1)),
                        _ => None,
                    };

                    let post = Post {
                        id: format!("post-{}", Utc::now().timestamp_millis()),
                        author: st.profile.display_name.clone(),
                        handle: st.profile.handle.clone(),
                        body,
                        created_at: now,
                        expires_at,
                        pinned: tag == "permanent",
                        archived: false,
                        tags: vec![tag.to_string()],
                        image_url,
                    };

                    st.posts.insert(0, post);
                    st.profile.posts_count += 1;
                }
                "attach" => {
                    // attach <post-id> <url>
                    if parts.len() >= 3 {
                        let pid = parts[1];
                        let url = parts[2];
                        if is_safe_media_url(url) {
                            if let Some(post) = st.posts.iter_mut().find(|p| p.id == *pid) {
                                post.image_url = Some(url.to_string());
                            }
                        } else {
                            tracing::warn!("Rejected unsafe media URL: {}", url);
                        }
                    }
                }
                "pin" => {
                    // pin <post-id>  → pin that specific post
                    // pin            → pin the newest post (legacy)
                    if let Some(pid) = parts.get(1) {
                        if let Some(post) = st.posts.iter_mut().find(|p| p.id == *pid) {
                            post.pinned = true;
                            post.expires_at = None;
                        }
                    } else if let Some(first) = st.posts.first_mut() {
                        first.pinned = true;
                        first.expires_at = None;
                    }
                }
                "unpin" => {
                    // unpin <post-id>
                    if let Some(pid) = parts.get(1) {
                        if let Some(post) =
                            st.posts.iter_mut().find(|p| p.id == *pid && p.pinned)
                        {
                            post.pinned = false;
                            post.expires_at = Some(Utc::now() + Duration::days(2));
                        }
                    }
                }
                "archive" | "hide" => {
                    // archive <post-id>  (alias: hide)
                    if let Some(pid) = parts.get(1) {
                        if let Some(post) = st.posts.iter_mut().find(|p| p.id == *pid) {
                            post.archived = true;
                        }
                    }
                }
                "unarchive" | "show" => {
                    // unarchive <post-id>  (alias: show)
                    if let Some(pid) = parts.get(1) {
                        if let Some(post) = st.posts.iter_mut().find(|p| p.id == *pid) {
                            post.archived = false;
                        }
                    }
                }
                "avatar" | "pic" => {
                    if let Some(url) = parts.get(1) {
                        if is_safe_avatar_url(url) {
                            st.profile.avatar_url = url.to_string();
                        } else {
                            tracing::warn!("Rejected unsafe avatar URL: {}", url);
                        }
                    }
                }
                "delpost" | "rmpost" => {
                    if let Some(pid) = parts.get(1) {
                        st.posts.retain(|p| p.id != *pid);
                        st.profile.posts_count = st.posts.len() as u64;
                    }
                }
                _ => {}
            }
        }

        prune_state(&mut st);
    }

    persist_and_broadcast(&state)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::load_snapshot;
    use crate::test_support::{env_with_key, headers_with_key, post, TestState, TEST_KEY};
    use axum::{body::Body, extract::FromRequest, http::Request, response::Response};

    /// Runs a command and waits for its snapshot write to finish.
    async fn run(t: &TestState, command: &str) {
        process_command(t.state.clone(), command).await.await.unwrap();
    }

    // ---- auth ----

    #[tokio::test]
    async fn auth_accepts_only_the_exact_key() {
        let _env = env_with_key().await;

        assert!(check_auth(&headers_with_key(TEST_KEY)));
        assert!(!check_auth(&headers_with_key("wrong")));
        assert!(!check_auth(&headers_with_key("")));
        assert!(!check_auth(&HeaderMap::new()));
    }

    #[tokio::test]
    async fn auth_fails_closed_without_a_configured_key() {
        let _env = env_with_key().await;

        env::set_var("RCS_SECRET_KEY", "");
        assert!(!check_auth(&headers_with_key("")));

        env::remove_var("RCS_SECRET_KEY");
        assert!(!check_auth(&headers_with_key(TEST_KEY)));
    }

    #[tokio::test]
    async fn unauthorized_webhook_changes_nothing() {
        let _env = env_with_key().await;
        let t = TestState::new();

        let res = rcs_webhook(State(t.clone()), HeaderMap::new(), "post hi".into())
            .await
            .into_response();

        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(read_state(&t).posts.is_empty());
        assert!(read_state(&t).inbound_logs.is_empty());
    }

    #[tokio::test]
    async fn inbound_log_requires_auth() {
        let _env = env_with_key().await;
        let t = TestState::new();

        let res = get_inbound(State(t.clone()), HeaderMap::new())
            .await
            .into_response();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = get_inbound(State(t.clone()), headers_with_key(TEST_KEY))
            .await
            .into_response();
        assert_eq!(res.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn cmd_accepts_query_or_body_and_rejects_empty() {
        let _env = env_with_key().await;
        let t = TestState::new();
        let call = |c: Option<&str>, body: Option<&str>| {
            cmd_handler(
                State(t.clone()),
                headers_with_key(TEST_KEY),
                Query(CmdParams { c: c.map(String::from) }),
                body.map(String::from),
            )
        };

        let res = call(Some("post from query"), None).await.into_response();
        assert_eq!(res.status(), StatusCode::OK);
        let res = call(None, Some("post from body")).await.into_response();
        assert_eq!(res.status(), StatusCode::OK);
        let res = call(None, Some("   ")).await.into_response();
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let bodies: Vec<String> = read_state(&t).posts.iter().map(|p| p.body.clone()).collect();
        assert_eq!(bodies, ["from body", "from query"]);
    }

    // ---- commands ----

    #[tokio::test]
    async fn post_defaults_to_two_days() {
        let t = TestState::new();
        run(&t, "post hello world").await;

        let st = read_state(&t);
        let p = &st.posts[0];
        assert_eq!(p.body, "hello world");
        assert_eq!(p.tags, ["2d"]);
        assert!(!p.pinned);
        assert_eq!(p.expires_at, Some(p.created_at + Duration::days(2)));
        assert_eq!(st.profile.posts_count, 1);
        assert_eq!(st.inbound_logs[0].raw_command, "post hello world");
    }

    #[tokio::test]
    async fn post_durations() {
        let cases = [
            ("1d", Some(Duration::days(1))),
            ("2d", Some(Duration::days(2))),
            ("1w", Some(Duration::weeks(1))),
            ("permanent", None),
        ];
        for (tag, lifetime) in cases {
            let t = TestState::new();
            run(&t, &format!("post {tag} hi")).await;

            let st = read_state(&t);
            let p = &st.posts[0];
            assert_eq!(p.body, "hi", "{tag}");
            assert_eq!(p.expires_at, lifetime.map(|d| p.created_at + d), "{tag}");
            assert_eq!(p.pinned, tag == "permanent", "{tag}");
        }
    }

    #[tokio::test]
    async fn post_takes_an_optional_image_url() {
        let t = TestState::new();
        run(&t, "post 1d /media/a.png caption").await;

        let st = read_state(&t);
        assert_eq!(st.posts[0].image_url.as_deref(), Some("/media/a.png"));
        assert_eq!(st.posts[0].body, "caption");
    }

    #[test]
    fn url_safety_rules() {
        for ok in ["https://x.test/a.png", "http://x.test/a.png", "/assets/a.png"] {
            assert!(is_safe_avatar_url(ok), "{ok}");
            assert!(is_safe_media_url(ok), "{ok}");
        }
        assert!(is_safe_media_url("/media/a.png"));
        assert!(!is_safe_avatar_url("/media/a.png"));
        for bad in ["javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", ""] {
            assert!(!is_safe_media_url(bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn attach_and_avatar_reject_unsafe_urls() {
        let t = TestState::new();
        write_state(&t).posts.push(post("a", None));
        let original_avatar = read_state(&t).profile.avatar_url.clone();

        run(&t, "attach a javascript:alert(1)").await;
        run(&t, "avatar javascript:alert(1)").await;
        assert_eq!(read_state(&t).posts[0].image_url, None);
        assert_eq!(read_state(&t).profile.avatar_url, original_avatar);

        run(&t, "attach a /media/a.png").await;
        run(&t, "avatar https://x.test/me.png").await;
        assert_eq!(read_state(&t).posts[0].image_url.as_deref(), Some("/media/a.png"));
        assert_eq!(read_state(&t).profile.avatar_url, "https://x.test/me.png");
    }

    #[tokio::test]
    async fn pin_and_unpin() {
        let t = TestState::new();
        let later = Some(Utc::now() + Duration::days(1));
        write_state(&t).posts = vec![post("new", later), post("old", later)];

        run(&t, "pin old").await;
        assert!(read_state(&t).posts[1].pinned);
        assert_eq!(read_state(&t).posts[1].expires_at, None);
        assert!(!read_state(&t).posts[0].pinned);

        let before = Utc::now();
        run(&t, "unpin old").await;
        let after = Utc::now();
        assert!(!read_state(&t).posts[1].pinned);
        let expiry = read_state(&t).posts[1].expires_at.expect("expiry");
        assert!(expiry >= before + Duration::days(2));
        assert!(expiry <= after + Duration::days(2));

        // Unpinning a post that isn't pinned must not extend its life.
        run(&t, "unpin new").await;
        assert_eq!(read_state(&t).posts[0].expires_at, later);

        // A bare "pin" targets the newest post.
        run(&t, "pin").await;
        assert!(read_state(&t).posts[0].pinned);
    }

    #[tokio::test]
    async fn archive_unarchive_and_aliases() {
        let t = TestState::new();
        write_state(&t).posts.push(post("a", None));

        for (hide, show) in [("archive", "unarchive"), ("hide", "show")] {
            run(&t, &format!("{hide} a")).await;
            assert!(read_state(&t).posts[0].archived, "{hide}");
            run(&t, &format!("{show} a")).await;
            assert!(!read_state(&t).posts[0].archived, "{show}");
        }
    }

    #[tokio::test]
    async fn delpost_and_clear() {
        let t = TestState::new();
        write_state(&t).posts = vec![post("a", None), post("b", None), post("c", None)];

        run(&t, "delpost b").await;
        assert_eq!(read_state(&t).posts.len(), 2);
        assert_eq!(read_state(&t).profile.posts_count, 2);

        run(&t, "CLEAR").await;
        assert!(read_state(&t).posts.is_empty());
        assert_eq!(read_state(&t).profile.posts_count, 0);
    }

    #[tokio::test]
    async fn commands_notify_subscribers() {
        let t = TestState::new();
        let mut rx = t.tx.subscribe();
        run(&t, "post hi").await;

        assert_eq!(rx.recv().await.unwrap(), "update");
    }

    #[tokio::test]
    async fn snapshot_writes_wait_their_turn_and_save_the_latest_state() {
        let t = TestState::new();
        let earlier_write = t.write_lock.lock().await;

        let write = process_command(t.state.clone(), "post first").await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!t.snapshot_path.exists(), "wrote without the lock");

        // Changes made while the write is queued must still reach disk.
        write_state(&t).posts.push(post("late", None));
        drop(earlier_write);
        write.await.unwrap();

        let saved = load_snapshot(&t.snapshot_path).await.expect("snapshot");
        assert_eq!(saved.posts.len(), 2);
    }

    // ---- uploads ----

    const PNG: &[u8] = &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

    async fn upload(t: &TestState, headers: HeaderMap, filename: &str, data: &[u8]) -> Response {
        let mut body = format!(
            "--XBOUND\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n\r\n"
        )
        .into_bytes();
        body.extend_from_slice(data);
        body.extend_from_slice(b"\r\n--XBOUND--\r\n");

        let request = Request::builder()
            .header("content-type", "multipart/form-data; boundary=XBOUND")
            .body(Body::from(body))
            .unwrap();
        let multipart = Multipart::from_request(request, &()).await.unwrap();

        upload_handler(State(t.state.clone()), headers, multipart)
            .await
            .into_response()
    }

    fn stored_files(t: &TestState) -> usize {
        std::fs::read_dir(&t.media_dir).unwrap().count()
    }

    #[test]
    fn image_sniffing_matches_extension() {
        assert!(is_plausible_image(PNG, "png"));
        assert!(is_plausible_image(&[0xFF, 0xD8, 0xFF, 0xE0], "jpg"));
        assert!(is_plausible_image(b"GIF89a", "gif"));
        assert!(is_plausible_image(b"RIFF\0\0\0\0WEBP", "webp"));

        assert!(!is_plausible_image(PNG, "jpg"));
        assert!(!is_plausible_image(b"RIFF\0\0\0\0WAVE", "webp"));
        assert!(!is_plausible_image(b"<html>", "png"));
        assert!(!is_plausible_image(b"GIF", "gif"));
        assert!(!is_plausible_image(PNG, "exe"));
        assert!(!is_plausible_image(b"<svg></svg>", "svg"));
    }

    #[tokio::test]
    async fn upload_stores_a_valid_image() {
        let _env = env_with_key().await;
        let t = TestState::new();

        let res = upload(&t, headers_with_key(TEST_KEY), "../../Photo.PNG", PNG).await;
        assert_eq!(res.status(), StatusCode::OK);

        let bytes = axum::body::to_bytes(res.into_body(), 1024).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let name = json["url"].as_str().unwrap().strip_prefix("/media/").unwrap();

        // The client's filename is discarded; only its extension survives.
        assert!(name.ends_with(".png"));
        assert!(!name.contains("Photo") && !name.contains('/'));
        assert_eq!(std::fs::read(t.media_dir.join(name)).unwrap(), PNG);
    }

    #[tokio::test]
    async fn upload_rejections_write_nothing() {
        let _env = env_with_key().await;
        let t = TestState::new();

        let res = upload(&t, HeaderMap::new(), "a.png", PNG).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);

        let res = upload(&t, headers_with_key(TEST_KEY), "a.exe", PNG).await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        let res = upload(&t, headers_with_key(TEST_KEY), "a.png", b"not an image").await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        for name in ["a.svg", "a.SVG"] {
            let res = upload(&t, headers_with_key(TEST_KEY), name, b"<svg></svg>").await;
            assert_eq!(res.status(), StatusCode::BAD_REQUEST, "{name}");
        }

        assert_eq!(stored_files(&t), 0);
    }
}
