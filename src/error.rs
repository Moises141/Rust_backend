use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;

/// All error responses use this instead of a plain-text body so any
/// frontend's `data.error` extraction has something to parse — a bare
/// (StatusCode, &str) sends a text/plain body that res.json() fails on,
/// silently dropping the specific message.
#[derive(Serialize)]
pub struct ErrorBody<'a> {
    pub error: &'a str,
}

pub fn err(status: StatusCode, message: &str) -> Response {
    (status, Json(ErrorBody { error: message })).into_response()
}
