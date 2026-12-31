mod admin;
mod error;
mod lounge;
mod mcp;
mod posts;
mod sse;
mod state;
#[cfg(test)]
mod test_support;

use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};
use state::{AppState, MAX_BODY_BYTES, MAX_UPLOAD_BYTES};
use std::{env, net::SocketAddr, path::PathBuf, sync::Arc, sync::RwLock};
use tokio::{fs, net::TcpListener, sync::broadcast};
use tower_http::{cors::Any, services::ServeDir};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let bind_addr = env::var("BIND").unwrap_or_else(|_| "127.0.0.1:3000".to_string());
    let data_dir = PathBuf::from(
        env::var("DATA_DIR").unwrap_or_else(|_| "/var/lib/rcs-html/data".to_string()),
    );

    fs::create_dir_all(&data_dir).await?;
    let media_dir = data_dir.join("media");
    fs::create_dir_all(&media_dir).await?;
    let lounge_media_dir = data_dir.join("lounge_media");
    fs::create_dir_all(&lounge_media_dir).await?;
    let lounge_file = data_dir.join("lounge.json");
    let mut initial_lounge = lounge::load_lounge(&lounge_file).await.unwrap_or_default();
    let _ = lounge::prune_lounge(&mut initial_lounge);
    let (lounge_tx, _lounge_rx) = broadcast::channel::<String>(100);
    let shared_lounge: lounge::SharedLoungeState = Arc::new(lounge::LoungeState {
        data: RwLock::new(initial_lounge),
        store_path: lounge_file,
        media_dir: lounge_media_dir,
        write_lock: Default::default(),
        tx: lounge_tx,
    });

    let snapshot_file = data_dir.join("snapshot.json");

    let mut initial_data = state::load_snapshot(&snapshot_file).await.unwrap_or_default();
    state::prune_state(&mut initial_data);
    let (tx, _rx) = broadcast::channel::<String>(100);

    let shared_state: state::SharedState = Arc::new(AppState {
        data: RwLock::new(initial_data),
        snapshot_path: snapshot_file,
        media_dir: media_dir.clone(),
        tx,
        write_lock: Default::default(),
    });

    let cors = tower_http::cors::CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let app = Router::new()
        .route("/health", get(admin::health_handler))
        .route("/api/profile", get(posts::get_profile))
        .route("/api/feed", get(posts::get_feed))
        .route("/api/feed/stream", get(sse::sse_handler))
        .route("/api/inbound", get(admin::get_inbound))
        .route("/webhook/rcs", post(admin::rcs_webhook))
        .route("/cmd", get(admin::cmd_handler).post(admin::cmd_handler))
        // Admin image upload — higher body limit, API-key protected.
        .route(
            "/api/admin/upload",
            post(admin::upload_handler).layer(DefaultBodyLimit::max(MAX_UPLOAD_BYTES)),
        )
        // Serve uploaded media files.
        .nest_service("/media", ServeDir::new(media_dir))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(shared_state)
        .merge(lounge::router(shared_lounge.clone()))
        .merge(mcp::router(shared_lounge))
        .layer(cors);

    let addr: SocketAddr = bind_addr.parse()?;
    tracing::info!("Server executing on {}", addr);

    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;

    Ok(())
}
