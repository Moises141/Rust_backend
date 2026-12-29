use crate::error::err;
use crate::state::{
    persist_and_broadcast, prune_state, read_state, write_state, Account, AppState, Session,
    SharedState,
};
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use axum_extra::extract::cookie::{Cookie, CookieJar, SameSite};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::OnceLock;
use uuid::Uuid;

/// A real Argon2 hash of an unguessable, unused password, computed once
/// and reused. Verifying against this on an "account not found" path
/// costs the same as a real password check, so the response time doesn't
/// tell an attacker whether a handle exists.
static DUMMY_HASH: OnceLock<String> = OnceLock::new();

fn dummy_hash() -> &'static str {
    DUMMY_HASH
        .get_or_init(|| {
            hash_password("timing-parity-only-never-used-as-a-real-password")
                .unwrap_or_else(|_| String::new())
        })
        .as_str()
}

// DECISIONS — do not reintroduce without discussion:
// - Auth is header-only (X-API-Key) for admin actions; see admin.rs. User
//   accounts use session cookies (HttpOnly; Secure; SameSite=Strict).
//   Only the SHA-256 of the raw token is stored — a snapshot-file leak
//   shouldn't hand out live sessions.
// - Signup can be disabled at runtime via `/cmd signup off` (or env
//   SIGNUP_ENABLED=false at boot) — see admin::process_command.

pub const SESSION_DAYS: i64 = 30;
pub const SESSION_COOKIE: &str = "rcs_session";

pub fn is_safe_avatar_url(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://") || url.starts_with("/assets/")
}

pub fn hash_token(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn generate_token() -> String {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut bytes);
    hex::encode(bytes)
}

pub fn hash_password(password: &str) -> Result<String, argon2::password_hash::Error> {
    use argon2::{
        password_hash::{rand_core::OsRng, PasswordHasher, SaltString},
        Argon2,
    };
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default().hash_password(password.as_bytes(), &salt)?;
    Ok(hash.to_string())
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    use argon2::{
        password_hash::{PasswordHash, PasswordVerifier},
        Argon2,
    };
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

/// Looks up the account behind the session cookie, if any, checking
/// expiry. Returns None on a missing, unknown, or expired cookie —
/// callers treat that uniformly as "not logged in".
pub fn authenticate(state: &AppState, jar: &CookieJar) -> Option<String> {
    let raw = jar.get(SESSION_COOKIE)?.value().to_string();
    let token_hash = hash_token(&raw);
    let st = read_state(state);
    let now = Utc::now();
    st.sessions
        .iter()
        .find(|s| s.token_hash == token_hash && s.expires_at > now)
        .map(|s| s.account_id.clone())
}

fn make_session_cookie(raw_token: &str) -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, raw_token.to_string()))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(time::Duration::days(SESSION_DAYS))
        .build()
}

fn clear_session_cookie() -> Cookie<'static> {
    Cookie::build((SESSION_COOKIE, ""))
        .http_only(true)
        .secure(true)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(time::Duration::seconds(0))
        .build()
}

#[derive(Deserialize)]
pub struct SignupBody {
    display_name: String,
    password: String,
}

#[derive(Serialize)]
struct SignupResponse {
    account_id: String,
    recovery_code: String,
    message: String,
}

pub async fn signup_handler(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<SignupBody>,
) -> Response {
    let display_name = body.display_name.trim().to_string();
    let password = body.password;

    if display_name.is_empty() || display_name.len() > 64 {
        return err(StatusCode::BAD_REQUEST, "Invalid display_name");
    }
    if password.len() < 8 || password.len() > 128 {
        return err(StatusCode::BAD_REQUEST, "Password must be 8–128 characters");
    }

    let mut st = write_state(&state);

    if !st.signup_enabled {
        return err(StatusCode::FORBIDDEN, "Signup is currently disabled");
    }

    if st
        .accounts
        .iter()
        .any(|a| a.display_name.eq_ignore_ascii_case(&display_name))
    {
        return err(StatusCode::CONFLICT, "Display name already taken");
    }

    let Ok(password_hash) = hash_password(&password) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "Hashing failed");
    };

    let recovery_code = generate_token();
    let Ok(recovery_hash) = hash_password(&recovery_code) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "Hashing failed");
    };

    let account = Account {
        id: Uuid::new_v4().to_string(),
        display_name: display_name.clone(),
        password_hash,
        recovery_hash: Some(recovery_hash),
        created_at: Utc::now(),
        avatar_url: String::new(),
    };
    let account_id = account.id.clone();
    st.accounts.push(account);

    let raw_token = generate_token();
    st.sessions.push(Session {
        token_hash: hash_token(&raw_token),
        account_id: account_id.clone(),
        expires_at: Utc::now() + Duration::days(SESSION_DAYS),
    });

    prune_state(&mut st);
    let data = st.clone();
    drop(st);
    persist_and_broadcast(&state, data);

    let jar = jar.add(make_session_cookie(&raw_token));
    (
        jar,
        Json(SignupResponse {
            account_id,
            recovery_code,
            message: "Account created. Save your recovery code — it will not be shown again."
                .into(),
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct LoginBody {
    display_name: String,
    password: String,
}

#[derive(Serialize)]
struct LoginResponse {
    account_id: String,
    display_name: String,
    avatar_url: String,
}

#[derive(Serialize)]
struct MeResponse {
    account_id: String,
    display_name: String,
    avatar_url: String,
    created_at: DateTime<Utc>,
}

pub async fn login_handler(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<LoginBody>,
) -> Response {
    let display_name = body.display_name.trim().to_string();

    let (account_id, name, avatar_url, raw_token) = {
        let st = read_state(&state);
        let Some(account) = st
            .accounts
            .iter()
            .find(|a| a.display_name.eq_ignore_ascii_case(&display_name))
        else {
            // No such account — still pay the Argon2 cost so this path
            // takes the same time as a wrong-password rejection below.
            // Otherwise the response-time difference lets someone
            // enumerate which handles exist.
            let _ = verify_password(&body.password, dummy_hash());
            return err(StatusCode::UNAUTHORIZED, "Invalid credentials");
        };
        if !verify_password(&body.password, &account.password_hash) {
            return err(StatusCode::UNAUTHORIZED, "Invalid credentials");
        }
        (
            account.id.clone(),
            account.display_name.clone(),
            account.avatar_url.clone(),
            generate_token(),
        )
    };

    {
        let mut st = write_state(&state);
        st.sessions.push(Session {
            token_hash: hash_token(&raw_token),
            account_id: account_id.clone(),
            expires_at: Utc::now() + Duration::days(SESSION_DAYS),
        });
        prune_state(&mut st);
        let data = st.clone();
        drop(st);
        persist_and_broadcast(&state, data);
    }

    let jar = jar.add(make_session_cookie(&raw_token));
    (
        jar,
        Json(LoginResponse {
            account_id,
            display_name: name,
            avatar_url,
        }),
    )
        .into_response()
}

pub async fn logout_handler(State(state): State<SharedState>, jar: CookieJar) -> Response {
    if let Some(raw) = jar.get(SESSION_COOKIE).map(|c| c.value().to_string()) {
        let token_hash = hash_token(&raw);
        let mut st = write_state(&state);
        st.sessions.retain(|s| s.token_hash != token_hash);
        let data = st.clone();
        drop(st);
        persist_and_broadcast(&state, data);
    }

    let jar = jar.add(clear_session_cookie());
    (jar, StatusCode::OK).into_response()
}

pub async fn me_handler(State(state): State<SharedState>, jar: CookieJar) -> impl IntoResponse {
    let Some(account_id) = authenticate(&state, &jar) else {
        return err(StatusCode::UNAUTHORIZED, "Login required");
    };
    let st = read_state(&state);
    let Some(account) = st.accounts.iter().find(|a| a.id == account_id) else {
        return err(StatusCode::UNAUTHORIZED, "Account not found");
    };
    Json(MeResponse {
        account_id: account.id.clone(),
        display_name: account.display_name.clone(),
        avatar_url: account.avatar_url.clone(),
        created_at: account.created_at,
    })
    .into_response()
}

#[derive(Deserialize)]
pub struct RecoverBody {
    display_name: String,
    recovery_code: String,
    new_password: String,
}

#[derive(Serialize)]
struct RecoverResponse {
    account_id: String,
    display_name: String,
    recovery_code: String,
    message: String,
}

/// Resets a password using a one-time recovery code. On success this also:
/// - rotates the recovery code (the old one is now spent — one-time only)
/// - invalidates every existing session for the account, since if the
///   password needed resetting, anything holding the old one shouldn't
///   stay logged in
/// - logs the caller in with a fresh session, same as signup does
pub async fn recover_handler(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<RecoverBody>,
) -> Response {
    let display_name = body.display_name.trim().to_string();
    let new_password = body.new_password;

    if new_password.len() < 8 || new_password.len() > 128 {
        return err(StatusCode::BAD_REQUEST, "Password must be 8–128 characters");
    }

    let mut st = write_state(&state);

    let Some(account) = st
        .accounts
        .iter_mut()
        .find(|a| a.display_name.eq_ignore_ascii_case(&display_name))
    else {
        // Timing parity with the "found but wrong code" path below.
        let _ = verify_password(&body.recovery_code, dummy_hash());
        return err(StatusCode::UNAUTHORIZED, "Invalid handle or recovery code");
    };

    let matches = account
        .recovery_hash
        .as_deref()
        .map(|h| verify_password(&body.recovery_code, h))
        .unwrap_or(false);

    if !matches {
        return err(StatusCode::UNAUTHORIZED, "Invalid handle or recovery code");
    }

    let Ok(new_password_hash) = hash_password(&new_password) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "Hashing failed");
    };

    let new_recovery_code = generate_token();
    let Ok(new_recovery_hash) = hash_password(&new_recovery_code) else {
        return err(StatusCode::INTERNAL_SERVER_ERROR, "Hashing failed");
    };

    account.password_hash = new_password_hash;
    account.recovery_hash = Some(new_recovery_hash);
    let account_id = account.id.clone();
    let returned_display_name = account.display_name.clone();

    st.sessions.retain(|s| s.account_id != account_id);

    let raw_token = generate_token();
    st.sessions.push(Session {
        token_hash: hash_token(&raw_token),
        account_id: account_id.clone(),
        expires_at: Utc::now() + Duration::days(SESSION_DAYS),
    });

    prune_state(&mut st);
    let data = st.clone();
    drop(st);
    persist_and_broadcast(&state, data);

    let jar = jar.add(make_session_cookie(&raw_token));
    (
        jar,
        Json(RecoverResponse {
            account_id,
            display_name: returned_display_name,
            recovery_code: new_recovery_code,
            message: "Password reset. Save your new recovery code — it will not be shown again."
                .into(),
        }),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct SetAvatarBody {
    avatar_url: String,
}

pub async fn set_avatar_handler(
    State(state): State<SharedState>,
    jar: CookieJar,
    Json(body): Json<SetAvatarBody>,
) -> impl IntoResponse {
    let Some(account_id) = authenticate(&state, &jar) else {
        return err(StatusCode::UNAUTHORIZED, "Login required");
    };

    let url = body.avatar_url.trim().to_string();
    if !url.is_empty() && !is_safe_avatar_url(&url) {
        return err(
            StatusCode::BAD_REQUEST,
            "Avatar URL must be http(s):// or /assets/…",
        );
    }

    let mut st = write_state(&state);
    let Some(account) = st.accounts.iter_mut().find(|a| a.id == account_id) else {
        return err(StatusCode::NOT_FOUND, "Account not found");
    };
    account.avatar_url = url.clone();

    for c in st.comments.iter_mut().filter(|c| c.account_id == account_id) {
        c.avatar_url = url.clone();
    }

    prune_state(&mut st);
    let data = st.clone();
    drop(st);
    persist_and_broadcast(&state, data);

    (StatusCode::OK, "Avatar updated").into_response()
}
