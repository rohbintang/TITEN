use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use std::collections::HashMap;
use std::sync::Arc;

use askama::Template;

use crate::AppState;

pub type S = Arc<AppState>;

pub fn esc(s: &str) -> String {
    s.replace('&', "\x26amp;")
        .replace('<', "\x26lt;")
        .replace('>', "\x26gt;")
        .replace('"', "\x26quot;")
}

/// Zona waktu tampilan: offset jam dari UTC (default 7 = WIB), dibaca sekali saat startup.
static TZ_OFFSET_HOURS: std::sync::OnceLock<i64> = std::sync::OnceLock::new();

pub fn init_tz(offset_hours: i64) {
    TZ_OFFSET_HOURS.set(offset_hours.clamp(-12, 14)).ok();
}

fn tz_off() -> i64 {
    *TZ_OFFSET_HOURS.get().unwrap_or(&7)
}

/// Label zona waktu panjang, mis. "WIB (UTC+7)" atau "UTC+0".
pub fn tz_label() -> String {
    let off = tz_off();
    if off == 7 {
        "WIB (UTC+7)".into()
    } else if off >= 0 {
        format!("UTC+{off}")
    } else {
        format!("UTC{off}")
    }
}

/// Epoch detik → "YYYY-MM-DD HH:MM <zona>" (tanpa dependency tanggal).
pub fn fmt_ts(secs: i64) -> String {
    fmt_ts_offset(secs, tz_off())
}

/// Sama seperti fmt_ts dengan offset eksplisit — agar dapat diuji tanpa OnceLock.
pub fn fmt_ts_offset(secs: i64, off: i64) -> String {
    let secs = secs + off * 3600;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, mi, _s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let zone = if off == 7 {
        "WIB".to_string()
    } else if off >= 0 {
        format!("UTC+{off}")
    } else {
        format!("UTC{off}")
    };
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02} {zone}")
}

/// Persen-encoding byte UTF-8 untuk query string (aman untuk teks non-ASCII).
fn enc(s: &str) -> String {
    s.as_bytes()
        .iter()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (*b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn f<'a>(m: &'a HashMap<String, String>, k: &str) -> &'a str {
    m.get(k).map(|s| s.as_str()).unwrap_or("")
}

const CSS: &str = include_str!("../assets/app.css");

/// Batang histogram sederhana (viewBox 0..100, lebar persen) — tanpa library chart.
fn bar_chart(vals: &[i64]) -> String {
    let max = vals.iter().copied().max().unwrap_or(0).max(1);
    let n = vals.len().max(1) as f32;
    let bw = 100.0 / n;
    let mut bars = String::new();
    for (i, v) in vals.iter().enumerate() {
        let x = i as f32 * bw;
        if *v == 0 {
            // bucket kosong = tick tipis warna redup, bukan batang palsu
            bars.push_str(&format!(
                "<rect x='{:.2}' y='98.6' width='{:.2}' height='1.4' fill='#e4e4e7'/>",
                x + bw * 0.15,
                bw * 0.7
            ));
            continue;
        }
        let h = (*v as f32 / max as f32) * 92.0;
        bars.push_str(&format!(
            "<rect x='{:.2}' y='{:.2}' width='{:.2}' height='{:.2}' fill='#6d28d9' rx='1.2'><title>{} alert</title></rect>",
            x + bw * 0.15,
            100.0 - h,
            bw * 0.7,
            h,
            v
        ));
    }
    format!(
        "<svg viewBox='0 0 100 100' preserveAspectRatio='none' style='width:100%;height:120px'>{bars}</svg>"
    )
}

fn redirect_login() -> Response {
    Redirect::to("/login").into_response()
}

fn user_or_login(st: &S, headers: &HeaderMap) -> Result<crate::security::User, Response> {
    let conn = st.db.lock().unwrap();
    crate::security::current_user(&conn, headers).ok_or_else(redirect_login)
}

fn admin_only(u: &crate::security::User) -> Result<(), Response> {
    if u.role == "admin" {
        Ok(())
    } else {
        Err((
            StatusCode::FORBIDDEN,
            render(ErrorTpl {
                title: "Tidak diizinkan".into(),
                user: u.clone(),
                active: String::new(),
                msg: "Halaman ini hanya dapat diakses oleh admin.".into(),
            }),
        )
            .into_response())
    }
}

/// Label alert yang menjadi sumber insiden (digabung dari semua alert satu grup).
fn incident_labels(
    conn: &rusqlite::Connection,
    id: i64,
) -> std::collections::BTreeMap<String, String> {
    let mut out = std::collections::BTreeMap::new();
    if let Ok(mut s) = conn.prepare(
        "SELECT a.labels_json FROM alerts a JOIN alert_groups g ON a.group_id=g.id WHERE g.incident_id=?1",
    ) {
        if let Ok(rows) = s.query_map([id], |r| r.get::<_, String>(0)) {
            for j in rows.flatten() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&j) {
                    if let Some(obj) = v.as_object() {
                        for (k, val) in obj {
                            out.insert(k.clone(), val.as_str().unwrap_or("").to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

/// Ambil daftar container Docker (async, di luar lock). None = belum dikonfigurasi.
async fn fetch_docker(
    st: &S,
) -> Option<Result<Vec<crate::integrations::Container>, String>> {
    let its = {
        let conn = st.db.lock().unwrap();
        crate::integrations::all_by_type(&conn, "docker")
    };
    if its.is_empty() {
        None
    } else {
        Some(crate::integrations::docker_containers_any(&st.http, &st.data_dir, &its).await)
    }
}

/// Panel konteks deployment untuk halaman detail insiden.
fn deploy_panel(
    docker: &Option<Result<Vec<crate::integrations::Container>, String>>,
    labels: &std::collections::BTreeMap<String, String>,
    start: i64,
) -> String {
    let mut s = String::from("<h2>Konteks deployment</h2>");
    match docker {
        None => s.push_str(
            "<p class='dim'>Docker belum dikonfigurasi — tambahkan integrasi Docker (mis. <code>unix:///var/run/docker.sock</code>) untuk melihat container terkait dan waktu perubahan terakhir.</p>",
        ),
        Some(Err(e)) => s.push_str(&format!(
            "<p class='err'>Konteks deployment tidak tersedia — Docker tidak dapat dihubungi. Halaman insiden tetap dapat digunakan.</p><details><summary>Detail teknis</summary><p class='dim'>{}</p></details>",
            esc(e)
        )),
        Some(Ok(cs)) => {
            let m = crate::integrations::match_container(cs, labels);
            if m.is_empty() {
                s.push_str(
                    "<p class='dim'>Tidak ada container yang cocok dengan label alert insiden ini.</p>",
                );
            }
            for c in m.iter().take(5) {
                let umur = start - c.created;
                let flag = if (0..86400).contains(&umur) {
                    format!(
                        " <span class='badge warn'>kandidat perubahan — dibuat {} jam sebelum insiden</span>",
                        umur / 3600
                    )
                } else {
                    String::new()
                };
                let lbls: String = c
                    .labels
                    .iter()
                    .map(|(k, v)| format!("<li><code>{}</code> = <code>{}</code></li>", esc(k), esc(v)))
                    .collect();
                s.push_str(&format!(
                    "<div class='card'><p><b>{}</b> {flag}</p><p class='dim'>image <code>{}</code> · {} · dibuat {}</p>{}</div>",
                    esc(&c.name),
                    esc(&c.image),
                    esc(&c.status),
                    esc(&fmt_ts(c.created)),
                    if lbls.is_empty() {
                        String::new()
                    } else {
                        format!("<details><summary>labels container</summary><ul>{lbls}</ul></details>")
                    }
                ));
            }
        }
    }
    s
}

// ---------- halaman umum ----------

pub async fn home(State(st): State<S>, headers: HeaderMap) -> Response {
    {
        let conn = st.db.lock().unwrap();
        if crate::db::setting(&conn, "wizard_done", "0") != "1" {
            return Redirect::to("/setup").into_response();
        }
        if crate::security::current_user(&conn, &headers).is_none() {
            return redirect_login();
        }
    }
    Redirect::to("/dashboard").into_response()
}

pub async fn login_get(State(st): State<S>, headers: HeaderMap) -> Response {
    {
        let conn = st.db.lock().unwrap();
        if crate::db::setting(&conn, "wizard_done", "0") != "1" {
            return Redirect::to("/setup").into_response();
        }
        if crate::security::current_user(&conn, &headers).is_some() {
            return Redirect::to("/dashboard").into_response();
        }
    }
    render(LoginTpl { title: "Masuk".into(), err: None })
}

pub async fn login_post(
    State(st): State<S>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let secure = crate::security::is_secure_request(&headers);
    let token = {
        let conn = st.db.lock().unwrap();
        let user = conn
            .query_row(
                "SELECT id, password_hash FROM users WHERE username=?1",
                [f(&form, "username")],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)),
            )
            .ok();
        match user {
            Some((id, hash)) if crate::security::verify_password(f(&form, "password"), &hash) => {
                crate::security::audit(&conn, Some(id), "login", "login berhasil");
                Some(crate::security::create_session(&conn, id))
            }
            _ => {
                crate::security::audit(&conn, None, "login", "login gagal");
                None
            }
        }
    };
    match token {
        Some(t) => {
            let mut resp = Redirect::to("/dashboard").into_response();
            resp.headers_mut().insert(
                axum::http::header::SET_COOKIE,
                crate::security::session_cookie(&t, secure).parse().unwrap(),
            );
            resp
        }
        None => render(LoginTpl {
            title: "Masuk".into(),
            err: Some("Username atau password salah.".into()),
        }),
    }
}

pub async fn logout(State(st): State<S>, headers: HeaderMap) -> Response {
    {
        let conn = st.db.lock().unwrap();
        if let Some(tok) = crate::security::cookie_value(&headers, "titen_session") {
            conn.execute("DELETE FROM sessions WHERE token=?1", [tok]).ok();
        }
    }
    let mut resp = Redirect::to("/login").into_response();
    resp.headers_mut().insert(
        axum::http::header::SET_COOKIE,
        "titen_session=; Path=/; HttpOnly; Max-Age=0".parse().unwrap(),
    );
    resp
}

// ---------- setup wizard ----------

/// Format durasi detik ke bentuk manusiawi (utk KPI). None -> "—".
pub fn fmt_dur(secs: Option<i64>) -> String {
    match secs {
        None => "—".into(),
        Some(s) if s < 60 => format!("{s} dtk"),
        Some(s) if s < 3600 => format!("{} mnt", s / 60),
        Some(s) => {
            let (h, m) = (s / 3600, (s % 3600) / 60);
            if m == 0 {
                format!("{h} jam")
            } else {
                format!("{h} jam {m} mnt")
            }
        }
    }
}

pub async fn setup_get(
    State(st): State<S>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let step: u8 = q.get("step").and_then(|s| s.parse().ok()).unwrap_or(1).clamp(1, 6);
    {
        let conn = st.db.lock().unwrap();
        if crate::db::setting(&conn, "wizard_done", "0") == "1" {
            return Redirect::to("/dashboard").into_response();
        }
    }
    let host = host_of(&headers);
    let tpl = {
        let conn = st.db.lock().unwrap();
        setup_tpl(&conn, step, &host)
    };
    render(tpl)
}

fn host_of(headers: &HeaderMap) -> String {
    let proto = if crate::security::is_secure_request(headers) {
        "https"
    } else {
        "http"
    };
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("localhost:8800");
    format!("{proto}://{host}")
}

fn setup_tpl(conn: &rusqlite::Connection, step: u8, host: &str) -> SetupTpl {
    let items: Vec<IntegrationRow> = if step == 5 {
        crate::integrations::list(conn).iter().map(IntegrationRow::from).collect()
    } else {
        Vec::new()
    };
    SetupTpl {
        title: format!("Setup — Langkah {step}/6"),
        step,
        host: host.to_string(),
        items,
    }
}

pub async fn setup_post(
    State(st): State<S>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let step: u8 = f(&form, "step").parse().unwrap_or(1);
    let skip = f(&form, "skip") == "1";
    let result: Result<u8, String> = (|| {
        let conn = st.db.lock().unwrap();
        match step {
            1 => {
                let (u, p) = (f(&form, "username").trim(), f(&form, "password"));
                if !crate::security::valid_username(u) {
                    Err("Username minimal 3 karakter (huruf, angka, titik, strip).".into())
                } else if !crate::security::valid_password(p) {
                    Err("Password harus 8-256 karakter.".into())
                } else {
                    let n: i64 = conn
                        .query_row("SELECT COUNT(*) FROM users", [], |r| r.get(0))
                        .unwrap_or(1);
                    if n == 0 {
                        conn.execute(
                            "INSERT INTO users(username,password_hash,role,created_at) VALUES(?1,?2,'admin',?3)",
                            rusqlite::params![u, crate::security::hash_password(p), crate::db::now()],
                        )
                        .map_err(|e| e.to_string())?;
                        crate::security::audit(&conn, None, "setup", "akun admin dibuat");
                    }
                    Ok(2)
                }
            }
            2 | 3 | 4 => {
                if skip || f(&form, "url").trim().is_empty() {
                    Ok(step + 1)
                } else {
                    let kind = match step {
                        2 => "prometheus",
                        3 => "loki",
                        _ => "alertmanager",
                    };
                    let cred = f(&form, "credential");
                    crate::integrations::upsert(
                        &conn,
                        &st.data_dir,
                        kind,
                        kind,
                        f(&form, "url"),
                        if cred.is_empty() { Some("") } else { Some(cred) },
                    )
                    .map_err(|e| e.to_string())?;
                    crate::security::audit(&conn, None, "setup", &format!("integrasi {kind} disimpan"));
                    Ok(step + 1)
                }
            }
            5 => {
                // hasil uji koneksi ditampilkan oleh halaman langkah 5 berikutnya
                Ok(5)
            }
            _ => {
                crate::db::set_setting(&conn, "wizard_done", "1");
                Ok(6)
            }
        }
    })();
    match result {
        Ok(2) => {
            // login otomatis akun admin yang baru dibuat saat wizard
            let token = {
                let conn = st.db.lock().unwrap();
                conn.query_row("SELECT id FROM users ORDER BY id LIMIT 1", [], |r| r.get::<_, i64>(0))
                    .ok()
                    .map(|id| crate::security::create_session(&conn, id))
            };
            let mut resp = Redirect::to("/setup?step=2").into_response();
            if let Some(t) = token {
                let secure = crate::security::is_secure_request(&headers);
                resp.headers_mut().insert(
                    axum::http::header::SET_COOKIE,
                    crate::security::session_cookie(&t, secure).parse().unwrap(),
                );
            }
            resp
        }
        Ok(5) => {
            test_all(&st).await;
            Redirect::to("/setup?step=5").into_response()
        }
        Ok(6) => Redirect::to("/dashboard").into_response(),
        Ok(n) => Redirect::to(&format!("/setup?step={n}")).into_response(),
        Err(e) => Redirect::to(&format!("/setup?step={step}&err={}", enc(&e))).into_response(),
    }
}

/// Uji koneksi semua integrasi (dipakai wizard langkah 5).
async fn test_all(st: &S) {
    let items = {
        let conn = st.db.lock().unwrap();
        crate::integrations::list(&conn)
    };
    for it in items {
        let r = crate::integrations::test(&st.http, &st.data_dir, &it).await;
        let (status, err) = match r {
            Ok(_) => ("ok", None),
            Err(e) => ("bad", Some(e)),
        };
        let conn = st.db.lock().unwrap();
        conn.execute(
            "UPDATE integrations SET health_status=?2,last_check_at=?3,last_error=?4 WHERE id=?1",
            rusqlite::params![it.id, status, crate::db::now(), err],
        )
        .ok();
    }
}

// ---------- dashboard ----------

pub async fn dashboard(State(st): State<S>, headers: HeaderMap) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    // data target Prometheus (di luar lock)
    let targets: Option<Result<Vec<(String, String, String)>, String>> = {
        let its = {
            let conn = st.db.lock().unwrap();
            crate::integrations::all_by_type(&conn, "prometheus")
        };
        if its.is_empty() {
            None
        } else {
            Some(crate::integrations::prometheus_targets_all(&st.http, &st.data_dir, &its).await)
        }
    };

    let (health_cls, health_txt, inc_list, active, critical, total_alerts, unacked, unanalyzed, buckets, recent) = {
        let conn = st.db.lock().unwrap();
        let now = crate::db::now();
        let active: i64 = conn
            .query_row("SELECT COUNT(*) FROM incidents WHERE status != 'closed'", [], |r| r.get(0))
            .unwrap_or(0);
        let critical: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM alerts WHERE status='firing' AND severity='critical'",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let total_alerts: i64 = conn
            .query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))
            .unwrap_or(0);
        let unacked: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM alerts WHERE status='firing' AND acknowledged_at IS NULL",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        let unanalyzed: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM incidents i WHERE i.status != 'closed'
                 AND NOT EXISTS (SELECT 1 FROM ai_analyses a WHERE a.incident_id = i.id)",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);

        // histogram alert per jam, 24 jam terakhir
        let mut buckets = vec![0i64; 24];
        let start = now - 24 * 3600;
        if let Ok(mut s) = conn.prepare("SELECT received_at FROM alerts WHERE received_at >= ?1") {
            if let Ok(rows) = s.query_map([start], |r| r.get::<_, i64>(0)) {
                for at in rows.flatten() {
                    let idx = ((at - start) / 3600).clamp(0, 23) as usize;
                    buckets[idx] += 1;
                }
            }
        }
        let recent = buckets.iter().sum::<i64>();

        let (health_cls, health_txt) = if critical > 0 {
            ("bad", "Bermasalah")
        } else if active > 0 {
            ("warn", "Perlu perhatian")
        } else {
            ("ok", "Sehat")
        };
        let inc_list: Vec<IncidentRow> = crate::incidents::list(&conn)
            .iter()
            .take(6)
            .map(IncidentRow::from)
            .collect();
        (
            health_cls,
            health_txt,
            inc_list,
            active,
            critical,
            total_alerts,
            unacked,
            unanalyzed,
            buckets,
            recent,
        )
    };

    // KPI operasional (rerata) dari seluruh data alert & insiden.
    let (kpi_mtta, kpi_mttr, kpi_mtbf, kpi_noise, kpi_top) = {
        let conn = st.db.lock().unwrap();
        let k = crate::db::kpi(&conn);
        (
            fmt_dur(k.mtta_secs),
            fmt_dur(k.mttr_secs),
            fmt_dur(k.mtbf_secs),
            match k.noise_per_incident {
                Some(v) => format!("{v:.1} alert / insiden"),
                None => "—".into(),
            },
            k.top_offenders,
        )
    };

    let chart_svg = bar_chart(&buckets);
    let chart_peak = buckets.iter().copied().max().unwrap_or(0);

    // panel kesehatan host + tabel target
    let (hosts_missing, hosts_err, hosts, up, down, donut_svg) = match &targets {
        None => (true, None, Vec::new(), 0, 0, String::new()),
        Some(Err(e)) => (false, Some(e.clone()), Vec::new(), 0, 0, String::new()),
        Some(Ok(t)) => {
            let up = t.iter().filter(|(_, _, h)| h == "up").count();
            let down = t.len() - up;
            let pct = if t.is_empty() { 0.0 } else { up as f32 / t.len() as f32 * 100.0 };
            let hosts = t
                .iter()
                .take(50)
                .map(|(instance, job, h)| HostRow {
                    instance: instance.clone(),
                    job: job.clone(),
                    up: h == "up",
                })
                .collect();
            (false, None, hosts, up, down, donut(pct))
        }
    };

    render(DashboardTpl {
        title: "Dashboard".into(),
        user: u.clone(),
        active: "dashboard".into(),
        health_cls: health_cls.into(),
        health_txt: health_txt.into(),
        critical,
        active_inc: active,
        unanalyzed,
        unacked,
        recent,
        total_alerts,
        chart_svg,
        chart_peak,
        inc_rows: inc_list,
        hosts_missing,
        hosts_err,
        hosts,
        up,
        down,
        donut: donut_svg,
        kpi_mtta,
        kpi_mttr,
        kpi_mtbf,
        kpi_noise,
        kpi_top,
    })
}

// ---------- alert ----------

pub async fn alerts_page(
    State(st): State<S>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    // filter triage: semua / belum ditangani / kritis / sudah ditangani
    let filter = q.get("f").map(|s| s.as_str()).unwrap_or("semua");
    let filter_conds: Vec<&str> = match filter {
        "belum" => vec!["a.status='firing' AND a.acknowledged_at IS NULL"],
        "kritis" => vec!["a.severity='critical'"],
        "selesai" => vec!["a.acknowledged_at IS NOT NULL"],
        _ => vec![],
    };
    let search = q.get("q").map(|s| s.trim().to_string()).unwrap_or_default();
    let like = format!("%{}%", crate::db::like_escape(&search));
    let searching = !search.is_empty();
    let page: i64 = q.get("page").and_then(|s| s.parse().ok()).unwrap_or(1).max(1);
    let offset = (page - 1) * PAGE_SIZE;
    {
        let conn = st.db.lock().unwrap();
        // jumlah total sesuai filter+pencarian untuk info pagination
        let cnt = |conds: &[&str]| -> i64 {
            let mut all: Vec<String> = conds.iter().map(|s| s.to_string()).collect();
            if searching {
                all.push(SEARCH_COND.to_string());
            }
            let w = if all.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", all.join(" AND "))
            };
            let sql = format!("SELECT COUNT(*) FROM alerts a {w}");
            if searching {
                conn.query_row(&sql, rusqlite::params![like], |r| r.get(0))
            } else {
                conn.query_row(&sql, [], |r| r.get(0))
            }
            .unwrap_or(0)
        };
        let total = cnt(&filter_conds);
        let where_sql = if filter_conds.is_empty() && !searching {
            String::new()
        } else {
            let mut all = filter_conds.clone();
            if searching {
                all.push(SEARCH_COND);
            }
            format!("WHERE {}", all.join(" AND "))
        };
        let rows = {
            let sql = format!(
                "SELECT a.id,a.alertname,a.severity,a.labels_json,a.status,a.received_at,a.acknowledged_at,g.incident_id
                 FROM alerts a LEFT JOIN alert_groups g ON a.group_id=g.id {where_sql}
                 ORDER BY a.id DESC LIMIT {PAGE_SIZE} OFFSET {offset}"
            );
            match conn.prepare(&sql) {
                Ok(mut s) => {
                    let r = if searching {
                        s.query_map(rusqlite::params![like], alert_row)
                    } else {
                        s.query_map([], alert_row)
                    };
                    r.map(|it| it.flatten().collect::<Vec<_>>()).unwrap_or_default()
                }
                Err(_) => Vec::new(),
            }
        };
        // jumlah per filter = ringkasan triage sekilas (ikut pencarian)
        let counts = [
            cnt(&[]),
            cnt(&["a.status='firing' AND a.acknowledged_at IS NULL"]),
            cnt(&["a.severity='critical'"]),
            cnt(&["a.acknowledged_at IS NOT NULL"]),
        ];
        let alerts_rows: Vec<AlertRow> = rows
            .iter()
            .map(|(id, name, sev, labels, status, received, ack, inc_id)| {
                let meta: Vec<String> = {
                    let v: serde_json::Value = serde_json::from_str(labels).unwrap_or_default();
                    ["instance", "job", "container", "pod"]
                        .iter()
                        .filter_map(|k| v[*k].as_str().map(|s| s.to_string()))
                        .collect()
                };
                AlertRow {
                    id: *id,
                    name: name.clone(),
                    severity: sev.clone(),
                    labels: labels.clone(),
                    status: status.clone(),
                    received: fmt_ts(*received),
                    acked: ack.is_some(),
                    inc_id: *inc_id,
                    meta: meta.join(" · "),
                }
            })
            .collect();
        render(AlertsTpl {
            title: "Alert".into(),
            user: u.clone(),
            active: "alerts".into(),
            filter: filter.to_string(),
            n_all: counts[0],
            n_belum: counts[1],
            n_kritis: counts[2],
            n_selesai: counts[3],
            rows: alerts_rows,
            p: Pager::new(&search, page, rows.len(), total),
        })
    }
}

const PAGE_SIZE: i64 = 25;
const SEARCH_COND: &str = "(a.alertname LIKE ?1 ESCAPE '\\' OR a.labels_json LIKE ?1 ESCAPE '\\')";

fn alert_row(r: &rusqlite::Row) -> rusqlite::Result<(i64, String, String, String, String, i64, Option<i64>, Option<i64>)> {
    Ok((
        r.get(0)?,
        r.get(1)?,
        r.get(2)?,
        r.get(3)?,
        r.get(4)?,
        r.get(5)?,
        r.get(6)?,
        r.get(7)?,
    ))
}

pub async fn alert_ack(State(st): State<S>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    {
        let conn = st.db.lock().unwrap();
        conn.execute(
            "UPDATE alerts SET acknowledged_by=?2, acknowledged_at=?3 WHERE id=?1",
            rusqlite::params![id, u.id, crate::db::now()],
        )
        .ok();
        crate::security::audit(&conn, Some(u.id), "acknowledge alert", &format!("alert #{id}"));
    }
    Redirect::to("/alerts").into_response()
}

// ---------- insiden ----------

pub async fn incidents_page(
    State(st): State<S>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let search = q.get("q").map(|s| s.trim().to_string()).unwrap_or_default();
    let page: i64 = q.get("page").and_then(|s| s.parse().ok()).unwrap_or(1).max(1);
    let (rows, total) = {
        let conn = st.db.lock().unwrap();
        crate::incidents::search_page(&conn, &search, PAGE_SIZE, (page - 1) * PAGE_SIZE)
    };
    render(IncidentsTpl {
        title: "Insiden".into(),
        user: u.clone(),
        active: "incidents".into(),
        rows: rows.iter().map(IncidentRow::from).collect(),
        p: Pager::new(&search, page, rows.len(), total),
    })
}

pub async fn incident_create(
    State(st): State<S>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let res = {
        let conn = st.db.lock().unwrap();
        let created = crate::incidents::create(&conn, f(&form, "title"), f(&form, "severity"), Some(f(&form, "note")));
        if let Ok(id) = &created {
            crate::security::audit(&conn, Some(u.id), "buat insiden", &format!("insiden #{id}"));
        }
        created
    };
    match res {
        Ok(id) => Redirect::to(&format!("/incidents/{id}")).into_response(),
        Err(e) => Redirect::to(&format!("/incidents?err={}", enc(&e))).into_response(),
    }
}

pub async fn incident_detail(
    State(st): State<S>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let docker = fetch_docker(&st).await;
    let tpl = {
        let conn = st.db.lock().unwrap();
        build_incident_tpl(&conn, id, &q, &docker, &u)
    };
    match tpl {
        Some(t) => render(t),
        None => render(ErrorTpl {
            title: "Tidak ditemukan".into(),
            user: u.clone(),
            active: String::new(),
            msg: "Insiden tidak ditemukan.".into(),
        }),
    }
}

fn build_incident_tpl(
    conn: &rusqlite::Connection,
    id: i64,
    q: &HashMap<String, String>,
    docker: &Option<Result<Vec<crate::integrations::Container>, String>>,
    u: &crate::security::User,
) -> Option<IncidentTpl> {
    let inc = crate::incidents::get(conn, id)?;
    let events = crate::incidents::events(conn, id);
    let (sections, recs) = crate::investigation::guided(conn, id);
    let ai_configured = !crate::db::setting(conn, "ai_base_url", "").is_empty();

    // konteks investigasi (deployment + asal alert)
    let labels = incident_labels(conn, id);
    let start = inc.started_at.unwrap_or(inc.created_at);

    // rantai alert → insiden (dari mana insiden ini berasal)
    let mut inc_alerts = Vec::new();
    if let Ok(mut s) = conn.prepare(
        "SELECT a.alertname,a.severity,a.status,a.received_at FROM alerts a JOIN alert_groups g ON a.group_id=g.id WHERE g.incident_id=?1 ORDER BY a.id",
    ) {
        if let Ok(it) = s.query_map([id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
            ))
        }) {
            for (name, sev, st, at) in it.flatten() {
                inc_alerts.push(IncAlertRow {
                    name,
                    severity: sev,
                    status: st,
                    received: fmt_ts(at),
                });
            }
        }
    }

    // pilihan penanggung jawab
    let users: Vec<(i64, String)> = conn
        .prepare("SELECT id, username FROM users ORDER BY username")
        .and_then(|mut s| {
            s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();

    let analysis = crate::incidents::latest_analysis(conn, id).map(|(model, result, at)| {
        let causes = result["kemungkinan_penyebab"]
            .as_array()
            .map(|a| {
                a.iter()
                    .enumerate()
                    .map(|(idx, c)| {
                        let label = c["label"].as_str().unwrap_or("dugaan");
                        CauseView {
                            index: idx,
                            penyebab: c["penyebab"].as_str().unwrap_or("-").to_string(),
                            terkonfirmasi: label == "terkonfirmasi",
                            claim: c["klaim_tanpa_bukti"].as_bool().unwrap_or(false),
                            bukti: str_list(&c["bukti_pendukung"]),
                            confirm: label != "terkonfirmasi" && inc.status != "closed",
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        AnalysisView {
            model,
            at: fmt_ts(at),
            ringkasan: result["ringkasan"].as_str().unwrap_or("-").to_string(),
            fakta: str_list(&result["fakta"]),
            causes,
            contra: str_list(&result["bukti_bertentangan"]),
            steps: str_list(&result["langkah_pemeriksaan"]),
        }
    });

    // detail teknis: referensi bukti (JSON mentah)
    let evidence_refs: Vec<String> = events
        .iter()
        .filter(|e| e.evidence_ref != "{}")
        .map(|e| e.evidence_ref.clone())
        .collect();

    Some(IncidentTpl {
        title: format!("Insiden #{id}"),
        user: u.clone(),
        active: "incidents".into(),
        id,
        msg: q.get("msg").cloned(),
        err: q.get("err").cloned(),
        inc_title: inc.title.clone(),
        inc_status: inc.status.clone(),
        inc_severity: inc.severity.clone(),
        status_cls: (if inc.status == "closed" { "ok" } else { "warn" }).into(),
        started: inc.started_at.map(fmt_ts).unwrap_or_else(|| "-".into()),
        created: fmt_ts(inc.created_at),
        resolution_note: inc.resolution_note.clone(),
        deploy: deploy_panel(docker, &labels, start),
        inc_alerts,
        show_actions: inc.status != "closed",
        users: users
            .iter()
            .map(|(uid, name)| UserOpt {
                id: *uid,
                name: name.clone(),
                selected: Some(*uid) == inc.assigned_to,
            })
            .collect(),
        sel_open: inc.status == "open",
        sel_investigating: inc.status == "investigating",
        sel_resolved: inc.status == "resolved",
        events: events
            .iter()
            .map(|e| EventRow {
                occurred: fmt_ts(e.occurred_at),
                kind: e.kind.clone(),
                summary: e.summary.clone(),
                evidence_ref: e.evidence_ref.clone(),
            })
            .collect(),
        sections,
        recs,
        ai_configured,
        analysis,
        evidence_refs,
    })
}

fn str_list(v: &serde_json::Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect())
        .unwrap_or_default()
}

pub async fn incident_update(
    State(st): State<S>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let res = {
        let conn = st.db.lock().unwrap();
        let r = match f(&form, "action") {
            "status" => crate::incidents::set_status(&conn, id, f(&form, "status"), &u),
            "assign" => {
                let v = f(&form, "assignee").parse::<i64>().ok();
                crate::incidents::assign(&conn, id, v, &u)
            }
            "note" => crate::incidents::add_note(&conn, id, f(&form, "note"), &u),
            "evidence" => crate::incidents::add_evidence(
                &conn,
                id,
                f(&form, "kind"),
                f(&form, "ref"),
                f(&form, "summary"),
                &u,
            ),
            "close" => crate::incidents::close(&conn, id, f(&form, "resolution_note"), &u),
            "confirm_cause" => {
                let idx = f(&form, "index").parse::<usize>().unwrap_or(usize::MAX);
                crate::incidents::confirm_cause(&conn, id, idx, &u)
            }
            _ => Err("Aksi tidak dikenal".into()),
        };
        if r.is_ok() {
            crate::security::audit(&conn, Some(u.id), "ubah insiden", &format!("insiden #{id}"));
        }
        r
    };
    match res {
        Ok(()) => Redirect::to(&format!("/incidents/{id}?msg=Perubahan%20tersimpan")).into_response(),
        Err(e) => Redirect::to(&format!("/incidents/{id}?err={}", enc(&e))).into_response(),
    }
}

pub async fn incident_analyze(State(st): State<S>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    // kumpulkan konteks tanpa menahan lock saat await
    let (context, model, base, mode, api_key, window_start) = {
        let conn = st.db.lock().unwrap();
        let base = crate::db::setting(&conn, "ai_base_url", "");
        let model = crate::db::setting(&conn, "ai_model", "");
        let mode = crate::db::setting(&conn, "ai_mode", "lokal");
        let api_key = {
            let enc = crate::db::setting(&conn, "ai_api_key", "");
            if enc.is_empty() {
                None
            } else {
                crate::security::decrypt(&st.data_dir, &enc).ok()
            }
        };
        if base.is_empty() {
            return Redirect::to(&format!(
                "/incidents/{id}?err={}",
                enc("Layanan AI belum dikonfigurasi — atur di halaman Integrasi.")
            ))
            .into_response();
        }
        let events = crate::incidents::events(&conn, id);
        let inc = match crate::incidents::get(&conn, id) {
            Some(i) => i,
            None => return Redirect::to("/incidents").into_response(),
        };
        let window_start = inc.started_at.unwrap_or_else(|| crate::db::now() - 3600);
        let mut context = format!("Insiden: {} (severity {}, status {}, mulai {})\nPeristiwa:\n", inc.title, inc.severity, inc.status, inc.started_at.map(fmt_ts).unwrap_or_else(|| "-".into()));
        for e in &events {
            context.push_str(&format!("- [{}] {} ({})\n", fmt_ts(e.occurred_at), e.summary, e.evidence_ref));
        }
        (context, model, base, mode, api_key, window_start)
    };

    // bukti metrik dari Prometheus (read-only) — evidence selektif
    let metric_evidence = {
        let its = {
            let conn = st.db.lock().unwrap();
            crate::integrations::all_by_type(&conn, "prometheus")
        };
        if its.is_empty() {
            String::new()
        } else {
            match crate::integrations::prometheus_query_any(&st.http, &st.data_dir, &its, "up").await
            {
                Ok(summary) => format!("Bukti metrik (PromQL `up`): {summary}\n"),
                Err(e) => format!("Bukti metrik tidak tersedia: {e}\n"),
            }
        }
    };
    // bukti log dari Loki (opsional) — label + rentang waktu insiden
    let log_evidence = {
        let its = {
            let conn = st.db.lock().unwrap();
            crate::integrations::all_by_type(&conn, "loki")
        };
        if its.is_empty() {
            String::new()
        } else {
            let selector = format!(r#"{{job=~".+"}}"#);
            match crate::integrations::loki_query_any(
                &st.http,
                &st.data_dir,
                &its,
                &selector,
                window_start,
                crate::db::now(),
            )
            .await
            {
                Ok(logs) => format!("Bukti log (LogQL {selector}):\n{logs}\n"),
                Err(e) => format!("Bukti log tidak tersedia: {e}\n"),
            }
        }
    };
    // konteks deployment (Docker) — kandidat perubahan untuk analisis
    let deploy_evidence = {
        let labels = {
            let conn = st.db.lock().unwrap();
            incident_labels(&conn, id)
        };
        match fetch_docker(&st).await {
            Some(Ok(cs)) => crate::integrations::context_summary(&cs, &labels),
            _ => String::new(),
        }
    };
    let context = format!("{context}{deploy_evidence}{metric_evidence}{log_evidence}");

    match crate::ai::analyze(&st.http, &mode, &base, &model, api_key.as_deref(), &context).await {
        Ok(rca) => {
            let result = serde_json::to_value(&rca).unwrap_or(serde_json::json!({}));
            {
                let conn = st.db.lock().unwrap();
                crate::incidents::save_analysis(&conn, id, &model, &result, &serde_json::json!({"metric": "up"}));
                crate::alerts::add_event(
                    &conn,
                    id,
                    "ai",
                    crate::db::now(),
                    &format!("Analisis RCA selesai (model {model})"),
                );
                crate::security::audit(&conn, Some(u.id), "analisis RCA", &format!("insiden #{id}"));
            }
            Redirect::to(&format!("/incidents/{id}?msg=Analisis%20RCA%20selesai")).into_response()
        }
        Err(e) => Redirect::to(&format!("/incidents/{id}?err={}", enc(&e))).into_response(),
    }
}

// ---------- laporan ----------

pub async fn report_html(State(st): State<S>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    if user_or_login(&st, &headers).is_err() {
        return redirect_login();
    }
    {
        let conn = st.db.lock().unwrap();
        match crate::report::incident_html(&conn, id) {
            Ok(html) => {
                let mut resp = Html(html).into_response();
                resp.headers_mut().insert(
                    axum::http::header::CONTENT_TYPE,
                    "text/html; charset=utf-8".parse().unwrap(),
                );
                return resp;
            }
            Err(e) => {
                return (StatusCode::NOT_FOUND, esc(&e)).into_response();
            }
        }
    }
}

pub async fn report_json(State(st): State<S>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    if user_or_login(&st, &headers).is_err() {
        return redirect_login();
    }
    let conn = st.db.lock().unwrap();
    match crate::report::incident_json(&conn, id) {
        Ok(v) => Json(v).into_response(),
        Err(e) => (StatusCode::NOT_FOUND, esc(&e)).into_response(),
    }
}

// Json kecil tanpa dependency tambahan
struct Json(serde_json::Value);
impl IntoResponse for Json {
    fn into_response(self) -> Response {
        (
            [(axum::http::header::CONTENT_TYPE, "application/json; charset=utf-8")],
            self.0.to_string(),
        )
            .into_response()
    }
}

// ---------- integrasi ----------

pub async fn integrations_page(State(st): State<S>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = admin_only(&u) {
        return r;
    }
    let (rows, ai_base, ai_model, ai_mode, window, webhook_token) = {
        let conn = st.db.lock().unwrap();
        let rows: Vec<IntegrationRow> =
            crate::integrations::list(&conn).iter().map(IntegrationRow::from).collect();
        (
            rows,
            crate::db::setting(&conn, "ai_base_url", ""),
            crate::db::setting(&conn, "ai_model", ""),
            crate::db::setting(&conn, "ai_mode", "lokal"),
            crate::db::setting(&conn, "group_window_secs", "300"),
            crate::db::setting(&conn, "webhook_token", ""),
        )
    };
    let host = host_of(&headers);
    render(IntegrationsTpl {
        title: "Integrasi".into(),
        user: u.clone(),
        active: "integrations".into(),
        msg: q.get("msg").cloned(),
        err: q.get("err").cloned(),
        uji_link: q.get("uji").map(|s| s == "1").unwrap_or(false),
        host,
        rows,
        ai_base,
        ai_model,
        ai_mode,
        window,
        webhook_token,
    })
}

pub async fn integration_save(State(st): State<S>, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = admin_only(&u) {
        return r;
    }
    let res = {
        let conn = st.db.lock().unwrap();
        if f(&form, "type") == "ai" {
            crate::db::set_setting(&conn, "ai_base_url", f(&form, "url").trim().trim_end_matches('/'));
            crate::db::set_setting(&conn, "ai_model", f(&form, "name").trim());
            let mode = if f(&form, "ai_mode") == "eksternal" {
                "eksternal"
            } else {
                "lokal"
            };
            crate::db::set_setting(&conn, "ai_mode", mode);
            let key = f(&form, "api_key").trim();
            if !key.is_empty() {
                crate::db::set_setting(
                    &conn,
                    "ai_api_key",
                    &crate::security::encrypt(&st.data_dir, key),
                );
            }
            let w: i64 = f(&form, "window").parse().unwrap_or(300);
            crate::db::set_setting(&conn, "group_window_secs", &w.clamp(60, 3600).to_string());
            crate::security::audit(&conn, Some(u.id), "ubah konfigurasi", &format!("AI mode={mode} & pengaturan"));
            Ok(())
        } else {
            let cred = f(&form, "credential");
            crate::integrations::upsert(
                &conn,
                &st.data_dir,
                f(&form, "type"),
                f(&form, "name"),
                f(&form, "url"),
                if cred.is_empty() { Some("") } else { Some(cred) },
            )
            .map(|_| {
                crate::security::audit(&conn, Some(u.id), "ubah konfigurasi", &format!("integrasi {}", f(&form, "type")))
            })
        }
    };
    match res {
        Ok(()) => Redirect::to("/integrations?msg=Tersimpan").into_response(),
        Err(e) => Redirect::to(&format!("/integrations?err={}", enc(&e))).into_response(),
    }
}

pub async fn integration_test(State(st): State<S>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = admin_only(&u) {
        return r;
    }
    let it = {
        let conn = st.db.lock().unwrap();
        crate::integrations::get(&conn, id)
    };
    match it {
        Some(it) => {
            let r = crate::integrations::test(&st.http, &st.data_dir, &it).await;
            let (status, err) = match &r {
                Ok(_) => ("ok", None),
                Err(e) => ("bad", Some(e.clone())),
            };
            {
                let conn = st.db.lock().unwrap();
                conn.execute(
                    "UPDATE integrations SET health_status=?2,last_check_at=?3,last_error=?4 WHERE id=?1",
                    rusqlite::params![id, status, crate::db::now(), err],
                )
                .ok();
                crate::security::audit(&conn, Some(u.id), "uji integrasi", &format!("integrasi #{id}"));
            }
            let msg = match r {
                Ok(m) => enc(&m),
                Err(e) => format!("err={}", enc(&e)),
            };
            let q = if msg.starts_with("err=") { msg } else { format!("msg={msg}") };
            Redirect::to(&format!("/integrations?{q}")).into_response()
        }
        None => Redirect::to("/integrations?err=Integrasi%20tidak%20ditemukan").into_response(),
    }
}

async fn toggle_integration(st: &S, u: &crate::security::User, id: i64, enabled: bool) -> Response {
    {
        let conn = st.db.lock().unwrap();
        crate::integrations::set_enabled(&conn, id, enabled);
        crate::security::audit(&conn, Some(u.id), "ubah konfigurasi", &format!("integrasi #{id} enable={enabled}"));
    }
    Redirect::to("/integrations?msg=Tersimpan").into_response()
}

pub async fn integration_enable(State(st): State<S>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = admin_only(&u) {
        return r;
    }
    toggle_integration(&st, &u, id, true).await
}

pub async fn integration_disable(State(st): State<S>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = admin_only(&u) {
        return r;
    }
    toggle_integration(&st, &u, id, false).await
}

/// Tes aliran end-to-end: panggil handler webhook secara internal dengan alert sintetis.
pub async fn integration_uji_webhook(State(st): State<S>, headers: HeaderMap) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = admin_only(&u) {
        return r;
    }
    let token = {
        let conn = st.db.lock().unwrap();
        crate::db::setting(&conn, "webhook_token", "")
    };
    let payload = serde_json::json!({
        "status": "firing",
        "alerts": [{
            "status": "firing",
            "labels": {"alertname": "TITENUji", "severity": "warning", "instance": "uji"},
            "annotations": {"summary": "Alert uji dari tombol uji aliran di halaman Integrasi"}
        }]
    })
    .to_string();
    let mut h = HeaderMap::new();
    h.insert(
        "x-titen-token",
        axum::http::HeaderValue::from_str(&token).unwrap_or_else(|_| axum::http::HeaderValue::from_static("")),
    );
    let resp = webhook_alertmanager(State(st.clone()), h, Query(HashMap::new()), payload).await;
    let ok = resp.status().is_success();
    {
        let conn = st.db.lock().unwrap();
        crate::security::audit(
            &conn,
            Some(u.id),
            "uji aliran webhook",
            if ok { "alert uji tercatat" } else { "gagal" },
        );
    }
    if ok {
        Redirect::to("/integrations?msg=Alert%20uji%20tercatat&uji=1").into_response()
    } else {
        Redirect::to("/integrations?err=Kirim%20alert%20uji%20gagal").into_response()
    }
}

// ---------- pengguna ----------

pub async fn users_page(State(st): State<S>, headers: HeaderMap, Query(q): Query<HashMap<String, String>>) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = admin_only(&u) {
        return r;
    }
    let rows = {
        let conn = st.db.lock().unwrap();
        conn.prepare("SELECT username, role, created_at FROM users ORDER BY id")
            .and_then(|mut s| {
                s.query_map([], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
                })
                .map(|it| it.flatten().collect::<Vec<_>>())
            })
            .unwrap_or_default()
    };
    render(UsersTpl {
        title: "Pengguna".into(),
        user: u.clone(),
        active: "users".into(),
        msg: q.get("msg").cloned(),
        err: q.get("err").cloned(),
        rows: rows
            .iter()
            .map(|(name, role, at)| UserRow {
                username: name.clone(),
                role: role.clone(),
                created: fmt_ts(*at),
            })
            .collect(),
    })
}

pub async fn user_create(State(st): State<S>, headers: HeaderMap, Form(form): Form<HashMap<String, String>>) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    if let Err(r) = admin_only(&u) {
        return r;
    }
    let res = (|| -> Result<(), String> {
        let conn = st.db.lock().unwrap();
        let username = f(&form, "username").trim();
        let role = f(&form, "role");
        if !crate::security::valid_username(username) {
            Err("Username minimal 3 karakter (huruf, angka, titik, strip).".to_string())
        } else if !crate::security::valid_password(f(&form, "password")) {
            Err("Password harus 8-256 karakter.".to_string())
        } else if !["admin", "operator"].contains(&role) {
            Err("Peran tidak dikenal.".to_string())
        } else {
            conn.execute(
                "INSERT INTO users(username,password_hash,role,created_at) VALUES(?1,?2,?3,?4)",
                rusqlite::params![username, crate::security::hash_password(f(&form, "password")), role, crate::db::now()],
            )
            .map_err(|e| {
                if e.to_string().contains("UNIQUE") {
                    "Username sudah dipakai.".to_string()
                } else {
                    e.to_string()
                }
            })?;
            crate::security::audit(&conn, Some(u.id), "buat pengguna", username);
            Ok(())
        }
    })();
    match res {
        Ok(()) => Redirect::to("/users?msg=Pengguna%20ditambahkan").into_response(),
        Err(e) => Redirect::to(&format!("/users?err={}", enc(&e))).into_response(),
    }
}

// ---------- webhook ----------

pub async fn webhook_alertmanager(
    State(st): State<S>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    body: String,
) -> Response {
    let token_expected = {
        let conn = st.db.lock().unwrap();
        crate::db::setting(&conn, "webhook_token", "")
    };
    let got = q
        .get("token")
        .map(|s| s.as_str())
        .or_else(|| {
            headers
                .get("x-titen-token")
                .and_then(|v| v.to_str().ok())
        })
        .unwrap_or("");
    // token selalu wajib (dibuat saat startup); salah/kosong → 401
    if token_expected.is_empty() || got != token_expected {
        return (StatusCode::UNAUTHORIZED, "token webhook tidak valid").into_response();
    }
    let payload: crate::alerts::WebhookPayload = match serde_json::from_str(&body) {
        Ok(p) => p,
        Err(_) => {
            return (StatusCode::BAD_REQUEST, "payload alert tidak valid").into_response();
        }
    };
    let conn = st.db.lock().unwrap();
    match crate::alerts::ingest(&conn, &payload) {
        Ok(incidents) => {
            crate::security::audit(&conn, None, "webhook alert", &format!("{} alert", payload.alerts.len()));
            Json(serde_json::json!({"status": "ok", "insiden_dibuat": incidents})).into_response()
        }
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, esc(&e)).into_response(),
    }
}

/// CSS aplikasi (dulu inline di HTML).
pub async fn app_css() -> Response {
    (
        [(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")],
        CSS,
    )
        .into_response()
}

// ---------- template view (Askama) ----------

fn render<T: Template>(t: T) -> Response {
    Html(t.render().expect("render template")).into_response()
}

/// Donut kesehatan host (conic-gradient).
fn donut(pct: f32) -> String {
    format!("<div class='donut' style='background:conic-gradient(var(--ok) 0 {pct:.1}%, var(--bad) {pct:.1}% 100%)'></div>")
}

struct HostRow {
    instance: String,
    job: String,
    up: bool,
}

struct IncidentRow {
    id: i64,
    title: String,
    status: String,
    severity: String,
    started: String,
    created: String,
    assignee: String,
}

impl From<&crate::incidents::Incident> for IncidentRow {
    fn from(i: &crate::incidents::Incident) -> Self {
        Self {
            id: i.id,
            title: i.title.clone(),
            status: i.status.clone(),
            severity: i.severity.clone(),
            started: i.started_at.map(fmt_ts).unwrap_or_else(|| "-".into()),
            created: fmt_ts(i.created_at),
            assignee: i.assigned_name.clone().unwrap_or_else(|| "-".into()),
        }
    }
}

struct AlertRow {
    id: i64,
    name: String,
    severity: String,
    labels: String,
    status: String,
    received: String,
    acked: bool,
    inc_id: Option<i64>,
    meta: String,
}

struct IncAlertRow {
    name: String,
    severity: String,
    status: String,
    received: String,
}

struct IntegrationRow {
    id: i64,
    name: String,
    kind: String,
    url: String,
    health_status: String,
    enabled: bool,
    checked: String,
    err: Option<String>,
}

impl From<&crate::integrations::Integration> for IntegrationRow {
    fn from(it: &crate::integrations::Integration) -> Self {
        Self {
            id: it.id,
            name: it.name.clone(),
            kind: it.kind.clone(),
            url: it.url.clone(),
            health_status: it.health_status.clone(),
            enabled: it.enabled,
            checked: it.last_check_at.map(fmt_ts).unwrap_or_else(|| "belum pernah".into()),
            err: it.last_error.clone(),
        }
    }
}

struct UserRow {
    username: String,
    role: String,
    created: String,
}

/// Data pagination + pencarian tabel (/alerts, /incidents).
struct Pager {
    q: String,     // nilai pencarian untuk input form
    q_enc: String, // untuk tautan (query string)
    page: i64,
    start: i64,
    end: i64,
    total: i64,
    has_prev: bool,
    has_next: bool,
    tz: String,
}

impl Pager {
    fn new(q: &str, page: i64, shown: usize, total: i64) -> Self {
        let page = page.max(1);
        let offset = (page - 1) * PAGE_SIZE;
        let end = (offset + shown as i64).min(total);
        Pager {
            q: q.to_string(),
            q_enc: enc(q),
            page,
            start: if total == 0 { 0 } else { offset + 1 },
            end,
            total,
            has_prev: page > 1,
            has_next: end < total,
            tz: tz_label(),
        }
    }
}

struct UserOpt {
    id: i64,
    name: String,
    selected: bool,
}

struct EventRow {
    occurred: String,
    kind: String,
    summary: String,
    evidence_ref: String,
}

struct CauseView {
    index: usize,
    penyebab: String,
    terkonfirmasi: bool,
    claim: bool,
    bukti: Vec<String>,
    confirm: bool,
}

struct AnalysisView {
    model: String,
    at: String,
    ringkasan: String,
    fakta: Vec<String>,
    causes: Vec<CauseView>,
    contra: Vec<String>,
    steps: Vec<String>,
}

#[derive(Template)]
#[template(path = "login.html")]
struct LoginTpl {
    title: String,
    err: Option<String>,
}

#[derive(Template)]
#[template(path = "setup.html")]
struct SetupTpl {
    title: String,
    step: u8,
    host: String,
    items: Vec<IntegrationRow>,
}

#[derive(Template)]
#[template(path = "error.html")]
struct ErrorTpl {
    title: String,
    user: crate::security::User,
    active: String,
    msg: String,
}

#[derive(Template)]
#[template(path = "dashboard.html")]
struct DashboardTpl {
    title: String,
    user: crate::security::User,
    active: String,
    health_cls: String,
    health_txt: String,
    critical: i64,
    active_inc: i64,
    unanalyzed: i64,
    unacked: i64,
    recent: i64,
    total_alerts: i64,
    chart_svg: String,
    chart_peak: i64,
    inc_rows: Vec<IncidentRow>,
    hosts_missing: bool,
    hosts_err: Option<String>,
    hosts: Vec<HostRow>,
    up: usize,
    down: usize,
    donut: String,
    kpi_mtta: String,
    kpi_mttr: String,
    kpi_mtbf: String,
    kpi_noise: String,
    kpi_top: Vec<(String, i64)>,
}

#[derive(Template)]
#[template(path = "alerts.html")]
struct AlertsTpl {
    title: String,
    user: crate::security::User,
    active: String,
    filter: String,
    n_all: i64,
    n_belum: i64,
    n_kritis: i64,
    n_selesai: i64,
    rows: Vec<AlertRow>,
    p: Pager,
}

#[derive(Template)]
#[template(path = "incidents.html")]
struct IncidentsTpl {
    title: String,
    user: crate::security::User,
    active: String,
    rows: Vec<IncidentRow>,
    p: Pager,
}

#[derive(Template)]
#[template(path = "incident.html")]
struct IncidentTpl {
    title: String,
    user: crate::security::User,
    active: String,
    id: i64,
    msg: Option<String>,
    err: Option<String>,
    inc_title: String,
    inc_status: String,
    inc_severity: String,
    status_cls: String,
    started: String,
    created: String,
    resolution_note: Option<String>,
    deploy: String,
    inc_alerts: Vec<IncAlertRow>,
    show_actions: bool,
    users: Vec<UserOpt>,
    sel_open: bool,
    sel_investigating: bool,
    sel_resolved: bool,
    events: Vec<EventRow>,
    sections: Vec<crate::investigation::Section>,
    recs: Vec<crate::investigation::Rec>,
    ai_configured: bool,
    analysis: Option<AnalysisView>,
    evidence_refs: Vec<String>,
}

#[derive(Template)]
#[template(path = "integrations.html")]
struct IntegrationsTpl {
    title: String,
    user: crate::security::User,
    active: String,
    msg: Option<String>,
    err: Option<String>,
    uji_link: bool,
    host: String,
    rows: Vec<IntegrationRow>,
    ai_base: String,
    ai_model: String,
    ai_mode: String,
    window: String,
    webhook_token: String,
}

#[derive(Template)]
#[template(path = "users.html")]
struct UsersTpl {
    title: String,
    user: crate::security::User,
    active: String,
    msg: Option<String>,
    err: Option<String>,
    rows: Vec<UserRow>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn webhook_tanpa_token_401_dengan_token_200() {
        let dir = std::env::temp_dir().join(format!("titen-webhook-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        crate::security::ensure_key(&dir).unwrap();
        let conn = crate::db::open(&dir).unwrap();
        crate::db::set_setting(&conn, "webhook_token", "tokenuji123");
        let st: S = std::sync::Arc::new(AppState {
            db: std::sync::Mutex::new(conn),
            http: reqwest::Client::new(),
            data_dir: dir.clone(),
        });
        let body = r#"{"alerts":[{"status":"firing","labels":{"alertname":"TITENUji","severity":"warning","instance":"uji"}}]}"#.to_string();

        // tanpa token → 401
        let r = webhook_alertmanager(State(st.clone()), HeaderMap::new(), Query(HashMap::new()), body.clone()).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // token salah → 401
        let mut q = HashMap::new();
        q.insert("token".to_string(), "salah".to_string());
        let r = webhook_alertmanager(State(st.clone()), HeaderMap::new(), Query(q), body.clone()).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        // token benar via query ?token= → 200
        let mut q = HashMap::new();
        q.insert("token".to_string(), "tokenuji123".to_string());
        let r = webhook_alertmanager(State(st.clone()), HeaderMap::new(), Query(q), body.clone()).await;
        assert_eq!(r.status(), StatusCode::OK);
        // token benar via header X-TITEN-Token → 200
        let mut h = HeaderMap::new();
        h.insert("x-titen-token", axum::http::HeaderValue::from_static("tokenuji123"));
        let r = webhook_alertmanager(State(st.clone()), h, Query(HashMap::new()), body).await;
        assert_eq!(r.status(), StatusCode::OK);
        std::fs::remove_dir_all(&dir).ok();
    }
}
