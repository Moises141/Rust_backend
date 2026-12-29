use crate::auth::authenticate;
use crate::error::err;
use crate::state::{
    persist_and_broadcast, prune_state, read_state, write_state, Comment, Profile, Reaction,
    ReactionKind, SharedState,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use axum_extra::extract::cookie::CookieJar;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub async fn get_profile(State(state): State<SharedState>) -> Json<Profile> {
    let st = read_state(&state);
    Json(st.profile.clone())
}

#[derive(Serialize)]
pub struct FeedPost {
    id: String,
    author: String,
    handle: String,
    body: String,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    pinned: bool,
    tags: Vec<String>,
    likes: u64,
    dislikes: u64,
    replies: u64,
    reposts: u64,
    image_url: Option<String>,
}

pub async fn get_feed(State(state): State<SharedState>) -> Json<Vec<FeedPost>> {
    let st = read_state(&state);
    let now = Utc::now();
    let visible: Vec<FeedPost> = st
        .posts
        .iter()
        .filter(|p| {
            !p.archived && (p.pinned || p.expires_at.map_or(true, |exp| exp > now))
        })
        .map(|p| {
            let likes = st
                .reactions
                .iter()
                .filter(|r| r.post_id == p.id && r.kind == ReactionKind::Like)
                .count() as u64;
            let dislikes = st
                .reactions
                .iter()
                .filter(|r| r.post_id == p.id && r.kind == ReactionKind::Dislike)
                .count() as u64;
            let replies = st.comments.iter().filter(|c| c.post_id == p.id).count() as u64;
            FeedPost {
                id: p.id.clone(),
                author: p.author.clone(),
                handle: p.handle.clone(),
                body: p.body.clone(),
                created_at: p.created_at,
                expires_at: p.expires_at,
                pinned: p.pinned,
                tags: p.tags.clone(),
                likes,
                dislikes,
                replies,
                reposts: p.reposts,
                image_url: p.image_url.clone(),
            }
        })
        .collect();
    Json(visible)
}

#[derive(Deserialize)]
pub struct ReactBody {
    kind: ReactionKind,
}

pub async fn react_handler(
    State(state): State<SharedState>,
    jar: CookieJar,
    Path(post_id): Path<String>,
    Json(body): Json<ReactBody>,
) -> impl IntoResponse {
    let Some(account_id) = authenticate(&state, &jar) else {
        return err(StatusCode::UNAUTHORIZED, "Login required");
    };

    let mut st = write_state(&state);

    if !st.posts.iter().any(|p| p.id == post_id) {
        return err(StatusCode::NOT_FOUND, "Post not found");
    }

    if let Some(pos) = st
        .reactions
        .iter()
        .position(|r| r.account_id == account_id && r.post_id == post_id)
    {
        if st.reactions[pos].kind == body.kind {
            st.reactions.remove(pos);
        } else {
            st.reactions[pos].kind = body.kind;
        }
    } else {
        st.reactions.push(Reaction {
            account_id,
            post_id,
            kind: body.kind,
        });
    }

    prune_state(&mut st);
    let data = st.clone();
    drop(st);
    persist_and_broadcast(&state, data);

    StatusCode::OK.into_response()
}

#[derive(Deserialize)]
pub struct CommentBody {
    body: String,
}

pub async fn comment_handler(
    State(state): State<SharedState>,
    jar: CookieJar,
    Path(post_id): Path<String>,
    Json(body): Json<CommentBody>,
) -> impl IntoResponse {
    let Some(account_id) = authenticate(&state, &jar) else {
        return err(StatusCode::UNAUTHORIZED, "Login required");
    };

    let text = body.body.trim().to_string();
    if text.is_empty() || text.len() > 2000 {
        return err(StatusCode::BAD_REQUEST, "Comment must be 1–2000 characters");
    }

    let mut st = write_state(&state);

    if !st.posts.iter().any(|p| p.id == post_id) {
        return err(StatusCode::NOT_FOUND, "Post not found");
    }

    let (display_name, avatar_url) = st
        .accounts
        .iter()
        .find(|a| a.id == account_id)
        .map(|a| (a.display_name.clone(), a.avatar_url.clone()))
        .unwrap_or_else(|| ("Unknown".into(), String::new()));

    st.comments.push(Comment {
        id: format!("c-{}", Uuid::new_v4()),
        account_id,
        display_name,
        avatar_url,
        post_id,
        body: text,
        created_at: Utc::now(),
    });

    prune_state(&mut st);
    let data = st.clone();
    drop(st);
    persist_and_broadcast(&state, data);

    StatusCode::CREATED.into_response()
}

pub async fn list_comments_handler(
    State(state): State<SharedState>,
    Path(post_id): Path<String>,
) -> impl IntoResponse {
    let st = read_state(&state);
    let list: Vec<Comment> = st
        .comments
        .iter()
        .filter(|c| c.post_id == post_id)
        .cloned()
        .collect();
    Json(list).into_response()
}
