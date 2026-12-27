mod ai;
mod alerts;
mod db;
mod incidents;
mod integrations;
mod investigation;
mod report;
mod security;
mod web;

use axum::{routing::{get, post}, Router};
use std::{path::PathBuf, sync::{Arc, Mutex}};

pub struct AppState {
    pub db: Mutex<rusqlite::Connection>,
    pub http: reqwest::Client,
    pub data_dir: PathBuf,
}

#[tokio::main]
async fn main() {
    let data_dir = std::env::var("TITEN_DATA").unwrap_or_else(|_| "data".into());
    std::fs::create_dir_all(&data_dir).expect("buat direktori data");
    security::ensure_key(std::path::Path::new(&data_dir)).expect("buat key file");
    let conn = db::open(std::path::Path::new(&data_dir)).expect("buka database");
    // token webhook dibuat acak sekali saat startup bila belum ada (32 hex)
    if db::setting(&conn, "webhook_token", "").is_empty() {
        db::set_setting(&conn, "webhook_token", &security::hex(&security::rand_bytes(16)));
    }
    web::init_tz(db::setting(&conn, "tz_offset_hours", "7").parse().unwrap_or(7));

    let state = Arc::new(AppState {
        db: Mutex::new(conn),
        http: reqwest::Client::new(),
        data_dir: PathBuf::from(&data_dir),
    });

    tokio::spawn(health_loop(state.clone()));

    let app = Router::new()
        .route("/", get(web::home))
        .route("/setup", get(web::setup_get).post(web::setup_post))
        .route("/login", get(web::login_get).post(web::login_post))
        .route("/logout", post(web::logout))
        .route("/dashboard", get(web::dashboard))
        .route("/alerts", get(web::alerts_page))
        .route("/alerts/{id}/ack", post(web::alert_ack))
        .route("/incidents", get(web::incidents_page).post(web::incident_create))
        .route("/incidents/{id}", get(web::incident_detail).post(web::incident_update))
        .route("/incidents/{id}/analyze", post(web::incident_analyze))
        .route("/incidents/{id}/report.html", get(web::report_html))
        .route("/incidents/{id}/report.json", get(web::report_json))
        .route("/integrations", get(web::integrations_page).post(web::integration_save))
        .route("/integrations/{id}/test", post(web::integration_test))
        .route("/integrations/{id}/enable", post(web::integration_enable))
        .route("/integrations/{id}/disable", post(web::integration_disable))
        .route("/integrations/uji-webhook", post(web::integration_uji_webhook))
        .route("/users", get(web::users_page).post(web::user_create))
        .route("/webhook/alertmanager", post(web::webhook_alertmanager))
        .route("/static/app.css", get(web::app_css))
        .route("/healthz", get(|| async { "ok" }))
        .layer(axum::middleware::from_fn(no_cache))
        .with_state(state);

    let addr = std::env::var("TITEN_ADDR").unwrap_or_else(|_| "127.0.0.1:8800".into());
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind alamat");
    println!("TITEN listening on http://{addr}");
    axum::serve(listener, app).await.expect("serve");
}

/// HTML tidak boleh di-cache browser — perubahan UI/UX harus langsung terlihat.
async fn no_cache(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let mut resp = next.run(req).await;
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        "no-store, must-revalidate".parse().unwrap(),
    );
    resp
}

async fn health_loop(st: Arc<AppState>) {
    loop {
        let interval: u64 = {
            let conn = st.db.lock().unwrap();
            let retention: i64 = db::setting(&conn, "retention_days", "90").parse().unwrap_or(90);
            if let Ok(n) = db::purge_old(&conn, retention) {
                if n > 0 {
                    println!("retensi: {n} baris data lama dihapus");
                }
            }
            db::setting(&conn, "poll_interval_secs", "60")
                .parse()
                .unwrap_or(60)
        };
        tokio::time::sleep(std::time::Duration::from_secs(interval)).await;
        integrations::check_health(&st).await;
    }
}
