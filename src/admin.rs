use crate::auth::is_safe_avatar_url;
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
use uuid::Uuid;

// DECISIONS — do not reintroduce without discussion:
// - Auth is header-only (X-API-Key), no query-param fallback: query
//   strings get logged by proxies/CDNs and would leak the secret.
// - /api/inbound requires the same X-API-Key as /cmd and /webhook/rcs —
//   it's a raw command log, not a public endpoint.
// - Admin actions (clear/post/pin/unpin/archive/unarchive/attach/avatar/
//   signup/delcomment/delpost/upload) remain X-API-Key only.
// - pin / unpin operate by post ID. Bare "pin" (no ID) still pins the
//   newest post for backward compatibility.
// - archive keeps the post in the snapshot but hides it from the public
//   feed. Archived posts are never pruned by expiration.
// - Media URLs must be http(s), /assets/, or /media/ (uploaded files).
// - Uploaded files live under DATA_DIR/media and are served at /media/.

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
    let allowed = ["jpg", "jpeg", "png", "gif", "webp", "svg"];
    if !allowed.contains(&ext.as_str()) {
        return err(
            StatusCode::BAD_REQUEST,
            "Only jpg/jpeg/png/gif/webp/svg images are accepted",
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
        "svg" => {
            let head = String::from_utf8_lossy(&data[..data.len().min(256)]).to_lowercase();
            head.contains("<svg")
        }
        _ => false,
    }
}

async fn process_command(state: SharedState, raw: &str) {
    let snapshot_data = {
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
                    st.reactions.clear();
                    st.comments.clear();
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
                        likes: 0,
                        replies: 0,
                        reposts: 0,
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
                        if let Some(post) = st.posts.iter_mut().find(|p| p.id == *pid) {
                            post.pinned = false;
                            // leave expires_at alone — if it already expired
                            // the post will disappear on next prune/feed read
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
                "signup" => {
                    if let Some(arg) = parts.get(1) {
                        match arg.to_lowercase().as_str() {
                            "on" | "enable" | "true" | "1" => st.signup_enabled = true,
                            "off" | "disable" | "false" | "0" => st.signup_enabled = false,
                            _ => {}
                        }
                    }
                }
                "delcomment" | "rmcomment" => {
                    if let Some(cid) = parts.get(1) {
                        st.comments.retain(|c| c.id != *cid);
                    }
                }
                "delpost" | "rmpost" => {
                    if let Some(pid) = parts.get(1) {
                        st.posts.retain(|p| p.id != *pid);
                        st.reactions.retain(|r| r.post_id != *pid);
                        st.comments.retain(|c| c.post_id != *pid);
                        st.profile.posts_count = st.posts.len() as u64;
                    }
                }
                _ => {}
            }
        }

        prune_state(&mut st);
        st.clone()
    };

    persist_and_broadcast(&state, snapshot_data);
}
