use crate::state::{read_state, Profile, SharedState};
use axum::{extract::State, Json};
use chrono::{DateTime, Utc};
use serde::Serialize;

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
        .map(|p| FeedPost {
            id: p.id.clone(),
            author: p.author.clone(),
            handle: p.handle.clone(),
            body: p.body.clone(),
            created_at: p.created_at,
            expires_at: p.expires_at,
            pinned: p.pinned,
            tags: p.tags.clone(),
            image_url: p.image_url.clone(),
        })
        .collect();
    Json(visible)
}
