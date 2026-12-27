use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Form;
use std::collections::HashMap;
use std::sync::Arc;

use crate::AppState;

pub type S = Arc<AppState>;

pub fn esc(s: &str) -> String {
    s.replace('&', "\x26amp;")
        .replace('<', "\x26lt;")
        .replace('>', "\x26gt;")
        .replace('"', "\x26quot;")
}

/// Epoch detik → "YYYY-MM-DD HH:MM:SS WIB" (tanpa dependency tanggal).
pub fn fmt_ts(secs: i64) -> String {
    let secs = secs + 7 * 3600; // WIB = UTC+7
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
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
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02} WIB")
}

fn enc(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            _ => format!("%{:02X}", c as u8),
        })
        .collect()
}

fn f<'a>(m: &'a HashMap<String, String>, k: &str) -> &'a str {
    m.get(k).map(|s| s.as_str()).unwrap_or("")
}

const CSS: &str = r#":root{--bg:#f6f9fc;--panel:#ffffff;--panel2:#f6f9fc;--line:#e5edf5;--line2:#d4dee9;--navy:#061b31;--label:#273951;--body:#52647b;--acc:#533afd;--acc-h:#4434d4;--acc-soft:#b9b9f9;--acc-tint:rgba(83,58,253,0.05);--dark:#1c1e54;--ok:#15be53;--ok-text:#0f7c37;--ok-bg:rgba(21,190,83,0.16);--ok-bd:rgba(21,190,83,0.4);--bad:#ea2261;--bad-text:#c2255c;--bad-bg:rgba(234,34,97,0.10);--bad-bd:rgba(234,34,97,0.32);--warn-text:#8a5a20;--warn-bg:rgba(155,104,41,0.12);--warn-bd:rgba(155,104,41,0.35);--info-text:#22649a;--info-bg:rgba(43,145,223,0.10);--info-bd:rgba(43,145,223,0.3);--sh-1:0px 1px 3px rgba(23,23,23,0.06);--sh-2:0px 2px 6px rgba(50,50,93,0.08),0px 14px 32px -18px rgba(50,50,93,0.22)}
*{box-sizing:border-box}
body{margin:0;font-family:'Source Sans 3',system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--label);line-height:1.5;font-size:15px;font-weight:400}
code,pre{font-family:'Source Code Pro',ui-monospace,SFMono-Regular,Menlo,monospace}
.shell{display:flex;min-height:100vh}
aside{width:224px;flex-shrink:0;background:var(--panel);border-right:1px solid var(--line);padding:22px 14px;display:flex;flex-direction:column;position:sticky;top:0;height:100vh}
.brand{display:flex;align-items:center;gap:10px;font-size:15px;font-weight:600;letter-spacing:-0.2px;color:var(--navy);padding:6px 10px 22px}
.logo{width:22px;height:22px;border-radius:4px;background:var(--acc)}
aside nav{display:flex;flex-direction:column;gap:2px}
aside nav a{color:var(--label);text-decoration:none;padding:8px 10px;border-radius:5px;font-size:13.5px;font-weight:400}
aside nav a:hover{background:var(--panel2);color:var(--navy);text-decoration:none}
aside nav a.active{background:var(--acc-tint);color:var(--acc);font-weight:500}
.side-foot{margin-top:auto;border-top:1px solid var(--line);padding:14px 10px 0;font-size:13px;color:var(--label)}
.content{flex:1;min-width:0;display:flex;flex-direction:column}
.topbar{display:flex;align-items:center;gap:16px;padding:15px 30px;border-bottom:1px solid var(--line);background:var(--panel);position:sticky;top:0;z-index:5}
.topbar h1{margin:0;font-size:19px;font-weight:400;letter-spacing:-0.4px;color:var(--navy)}
main{padding:26px 30px 44px;width:100%;max-width:1180px}
h2{font-size:15px;font-weight:500;letter-spacing:-0.2px;color:var(--navy);margin:24px 0 10px}
.dim{color:var(--body);font-size:13px}
.sub{color:var(--body);font-size:12px;margin-top:2px;font-variant-numeric:tabular-nums}
code{background:var(--panel2);border:1px solid var(--line);padding:1px 5px;border-radius:4px;font-size:11.5px;color:var(--navy)}
pre{background:#0a2540;color:#cfe0f0;border-radius:6px;padding:15px 17px;overflow:auto;font-size:11.5px;line-height:1.8}
a{color:var(--acc);text-decoration:none} a:hover{text-decoration:underline}
table{border-collapse:separate;border-spacing:0;width:100%;font-size:13px;background:var(--panel);border:1px solid var(--line);border-radius:6px;overflow:hidden;font-variant-numeric:tabular-nums}
th{color:var(--body);font-weight:500;text-align:left;font-size:11px;letter-spacing:.01em;background:#fbfcfe}
th,td{padding:7px 13px;border-bottom:1px solid var(--line);vertical-align:top;white-space:nowrap}
td:first-child{white-space:normal}
td.wrap{white-space:normal}
tr:last-child td{border-bottom:0}
tr:hover td{background:#fbfcfe}
.badge{display:inline-block;padding:1px 7px;border-radius:4px;font-size:10.5px;font-weight:500;letter-spacing:.02em;border:1px solid transparent}
.badge.ok{background:var(--ok-bg);color:var(--ok-text);border-color:var(--ok-bd)}
.badge.bad{background:var(--bad-bg);color:var(--bad-text);border-color:var(--bad-bd)}
.badge.warn{background:var(--warn-bg);color:var(--warn-text);border-color:var(--warn-bd)}
.badge.info{background:var(--info-bg);color:var(--info-text);border-color:var(--info-bd)}
.chips{display:flex;gap:6px;flex-wrap:wrap;margin:4px 0 16px}
.chip{padding:5px 11px;border-radius:4px;border:1px solid var(--line2);background:var(--panel);color:var(--label);font-size:12px;font-weight:500;text-decoration:none}
.chip:hover{background:var(--panel2);color:var(--navy);text-decoration:none}
.chip.active{background:var(--acc);border-color:var(--acc);color:#fff}
button{cursor:pointer;background:var(--panel);color:var(--label);border:1px solid var(--line2);padding:6px 13px;border-radius:4px;font-family:inherit;font-size:13px;font-weight:500;box-shadow:var(--sh-1)}
button:hover{background:var(--panel2);filter:none}
form.block button,form button[type=submit],details form button{background:var(--acc);border-color:var(--acc);color:#fff;box-shadow:rgba(50,50,93,0.25) 0 1px 3px,rgba(0,0,0,0.1) 0 1px 2px}
form.block button:hover,form button[type=submit]:hover,details form button:hover{background:var(--acc-h);border-color:var(--acc-h)}
button[name=skip]{background:var(--panel);color:var(--label);border-color:var(--line2);box-shadow:var(--sh-1)}
.side-foot button{padding:3px 9px;font-size:11.5px}
input,select,textarea{background:var(--panel);border:1px solid var(--line2);color:var(--navy);padding:7px 10px;border-radius:4px;font-family:inherit;font-size:13.5px;width:min(100%,260px)}
textarea{width:min(100%,380px)}
input:focus,select:focus,textarea:focus{outline:0;border-color:var(--acc);box-shadow:0 0 0 3px rgba(83,58,253,0.15)}
label{display:inline-flex;flex-direction:column;gap:5px;font-size:12.5px;font-weight:500;color:var(--label);margin:6px 0}
form.block{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:18px 20px;margin:10px 0;box-shadow:var(--sh-1)}
form.block p{display:flex;flex-wrap:wrap;align-items:flex-end;gap:12px;margin:2px 0}
form.inline{display:inline-block;margin:2px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(215px,1fr));gap:14px;margin:6px 0 18px}
.stat{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:17px 19px;display:flex;flex-direction:column;gap:6px;box-shadow:var(--sh-2)}
.stat-label{color:var(--body);font-size:11px;font-weight:500;letter-spacing:.01em}
.stat-value{font-size:29px;font-weight:400;letter-spacing:-0.6px;line-height:1.15;color:var(--navy);font-variant-numeric:tabular-nums}
.stat-value.ok{color:var(--ok-text)} .stat-value.bad{color:var(--bad-text)} .stat-value.warn{color:var(--warn-text)}
.stat-sub{color:var(--body);font-size:12.5px;font-variant-numeric:tabular-nums}
.panels{display:grid;grid-template-columns:repeat(auto-fit,minmax(330px,1fr));gap:14px;margin-bottom:14px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:19px 21px;min-width:0;box-shadow:var(--sh-1)}
.panel h2{margin:2px 0 12px}
.card{background:#fbfcfe;border:1px solid var(--line);border-radius:5px;padding:13px 15px;margin:8px 0}
.msg{background:var(--ok-bg);color:var(--ok-text);border:1px solid var(--ok-bd);border-left:3px solid var(--ok);padding:9px 13px;border-radius:4px;font-size:13px}
.err{background:var(--bad-bg);color:var(--bad-text);border:1px solid var(--bad-bd);border-left:3px solid var(--bad);padding:9px 13px;border-radius:4px;font-size:13px}
.btn-link{display:inline-block;background:var(--acc);color:#fff;padding:6px 13px;border-radius:4px;font-size:13px;font-weight:500;text-decoration:none;margin-top:8px;box-shadow:rgba(50,50,93,0.25) 0 1px 3px,rgba(0,0,0,0.1) 0 1px 2px}
.btn-link:hover{background:var(--acc-h);text-decoration:none}
.chart-axis{display:flex;justify-content:space-between;font-size:10.5px;color:var(--body);margin-top:4px;font-variant-numeric:tabular-nums}
details{margin:10px 0;border:1px solid var(--line);border-radius:6px;padding:11px 15px;background:var(--panel)}
td details{border:0;background:transparent;padding:0;margin:0;display:inline-block}
summary{cursor:pointer;font-weight:500;font-size:13px;color:var(--navy)}
.donut{width:112px;height:112px;border-radius:50%;position:relative;margin:6px 0 10px}
.donut::after{content:'';position:absolute;inset:24%;background:var(--panel);border-radius:50%}
.legend{display:flex;gap:16px;font-size:12.5px;color:var(--body);flex-wrap:wrap}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:5px}
.auth{min-height:100vh;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;padding:24px}
.auth .brand{padding:0}
.auth .box{width:min(620px,100%);background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:30px 32px;box-shadow:rgba(50,50,93,0.25) 0 30px 45px -30px,rgba(0,0,0,0.1) 0 18px 36px -18px}
@media(max-width:820px){.shell{flex-direction:column}aside{width:100%;height:auto;position:static;flex-direction:row;flex-wrap:wrap;align-items:center}aside nav{flex-direction:row;flex-wrap:wrap}.side-foot{margin:0 0 0 auto;border:0;padding:0}}"#;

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
                "<rect x='{:.2}' y='98.6' width='{:.2}' height='1.4' fill='#e5e7eb'/>",
                x + bw * 0.15,
                bw * 0.7
            ));
            continue;
        }
        let h = (*v as f32 / max as f32) * 92.0;
        bars.push_str(&format!(
            "<rect x='{:.2}' y='{:.2}' width='{:.2}' height='{:.2}' fill='#533afd' rx='1.2'><title>{} alert</title></rect>",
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

fn page(title: &str, user: Option<&crate::security::User>, body: &str) -> String {
    let shell = match user {
        Some(u) => {
            let active = |label: &str| {
                if title.starts_with(label) {
                    " class=\"active\""
                } else {
                    ""
                }
            };
            let admin_links = if u.role == "admin" {
                format!(
                    "<a href=\"/integrations\"{}>Integrasi</a><a href=\"/users\"{}>Pengguna</a>",
                    active("Integrasi"),
                    active("Pengguna")
                )
            } else {
                String::new()
            };
            format!(
                r#"<div class="shell"><aside>
<div class="brand"><span class="logo"></span>TITEN</div>
<nav><a href="/dashboard"{d}>Dashboard</a><a href="/alerts"{a}>Alert</a><a href="/incidents"{i}>Insiden</a>{admin}</nav>
<div class="side-foot">{user} · <form class="inline" method="post" action="/logout"><button>Keluar</button></form></div>
</aside><div class="content"><header class="topbar"><h1>{title}</h1></header><main>{body}</main></div></div>"#,
                d = active("Dashboard"),
                a = active("Alert"),
                i = active("Insiden"),
                admin = admin_links,
                user = esc(&u.username),
                title = esc(title),
                body = body
            )
        }
        None => format!(
            r#"<div class="auth"><div class="brand"><span class="logo"></span>TITEN</div><div class="box">{body}</div></div>"#
        ),
    };
    format!(
        r#"<!doctype html><html lang="id"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{} — TITEN</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Source+Sans+3:wght@300;400;500;600&family=Source+Code+Pro:wght@400;500;700&display=swap" rel="stylesheet">
<style>{CSS}</style></head><body>{shell}</body></html>"#,
        esc(title)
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
            Html(page(
                "Tidak diizinkan",
                Some(u),
                "<p class='err'>Halaman ini hanya dapat diakses oleh admin.</p>",
            )),
        )
            .into_response())
    }
}

fn notices(q: &HashMap<String, String>) -> String {
    let mut out = String::new();
    if let Some(m) = q.get("msg") {
        out.push_str(&format!("<p class='msg'>{}</p>", esc(m)));
    }
    if let Some(e) = q.get("err") {
        out.push_str(&format!("<p class='err'>{}</p>", esc(e)));
    }
    out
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
    let it = {
        let conn = st.db.lock().unwrap();
        crate::integrations::by_type(&conn, "docker")
    };
    match it {
        Some(it) if it.enabled => {
            Some(crate::integrations::docker_containers(&st.http, &st.data_dir, &it).await)
        }
        _ => None,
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
    Html(page(
        "Masuk",
        None,
        r#"<h1>Masuk ke TITEN</h1>
<form class="block" method="post" action="/login">
<p><label>Username <input name="username" required></label></p>
<p><label>Password <input name="password" type="password" required></label></p>
<p><button>Masuk</button></p></form>"#,
    ))
    .into_response()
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
        None => Html(page(
            "Masuk",
            None,
            r#"<h1>Masuk ke TITEN</h1><p class="err">Username atau password salah.</p>
<form class="block" method="post" action="/login">
<p><label>Username <input name="username" required></label></p>
<p><label>Password <input name="password" type="password" required></label></p>
<p><button>Masuk</button></p></form>"#,
        ))
        .into_response(),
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
    let body = {
        let conn = st.db.lock().unwrap();
        wizard_step(&conn, step, &host)
    };
    Html(page(
        &format!("Setup — Langkah {step}/6"),
        None,
        &body,
    ))
    .into_response()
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

fn wizard_step(conn: &rusqlite::Connection, step: u8, host: &str) -> String {
    let head = |s: &str| format!("<h1>Setup TITEN — {s}</h1>");
    match step {
        1 => format!(
            "{}<p>Selamat datang di TITEN. Platform ini membantu Anda memahami infrastruktur melalui data monitoring yang sudah ada. Mulai dengan membuat akun admin.</p>
<form class='block' method='post' action='/setup'><input type='hidden' name='step' value='1'>
<p><label>Username admin <input name='username' required minlength='3'></label></p>
<p><label>Password admin (min. 8 karakter) <input name='password' type='password' required minlength='8'></label></p>
<p><button>Lanjut</button></p></form>",
            head("Welcome")
        ),
        2 => format!(
            "{}<p>Hubungkan Prometheus agar TITEN dapat membaca data metrik Anda (akses read-only). Isi URL Prometheus, misalnya <code>http://prometheus:9090</code>.</p>
<form class='block' method='post' action='/setup'><input type='hidden' name='step' value='2'>
<p><label>URL Prometheus <input name='url' type='url' required placeholder='http://prometheus:9090'></label></p>
<p><label>Kredensial (opsional, format <code>user:pass</code> atau token) <input name='credential'></label></p>
<p><button>Simpan & Lanjut</button> <button name='skip' value='1' formnovalidate>Lewati</button></p></form>",
            head("Connect Prometheus")
        ),
        3 => format!(
            "{}<p>Hubungkan Loki (opsional) agar TITEN dapat membaca log untuk investigasi. Boleh dilewati.</p>
<form class='block' method='post' action='/setup'><input type='hidden' name='step' value='3'>
<p><label>URL Loki <input name='url' type='url' placeholder='http://loki:3100'></label></p>
<p><label>Kredensial (opsional) <input name='credential'></label></p>
<p><button>Simpan & Lanjut</button> <button name='skip' value='1' formnovalidate>Lewati</button></p></form>",
            head("Connect Loki (opsional)")
        ),
        4 => format!(
            "{}<p>Arahkan Alertmanager ke TITEN agar alert diterima dan dikelompokkan menjadi insiden. Salin konfigurasi berikut ke <code>alertmanager.yml</code> Anda, lalu isi URL Alertmanager untuk uji koneksi.</p>
<pre>{}</pre>
<form class='block' method='post' action='/setup'><input type='hidden' name='step' value='4'>
<p><label>URL Alertmanager <input name='url' type='url' placeholder='http://alertmanager:9093'></label></p>
<p><button>Simpan & Lanjut</button> <button name='skip' value='1' formnovalidate>Lewati</button></p></form>",
            head("Configure Alertmanager webhook"),
            esc(&format!(
                "receivers:\n  - name: 'titen'\n    webhook_configs:\n      - url: '{host}/webhook/alertmanager'\n\nroute:\n  receiver: 'titen'"
            ))
        ),
        5 => {
            let mut tests = String::new();
            for it in crate::integrations::list(conn) {
                let status = match it.health_status.as_str() {
                    "ok" => "<span class='badge ok'>terhubung</span>",
                    "bad" => "<span class='badge bad'>bermasalah</span>",
                    _ => "<span class='badge info'>belum diuji</span>",
                };
                tests.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&it.name),
                    esc(&it.kind),
                    status,
                    esc(it.last_error.as_deref().unwrap_or("-")),
                ));
            }
            if tests.is_empty() {
                tests = "<tr><td colspan='4'>Belum ada integrasi yang dikonfigurasi — tidak masalah, Anda dapat menambahkannya nanti.</td></tr>".into();
            }
            format!(
                "{}<p>Uji koneksi integrasi yang sudah dikonfigurasi.</p>
<table><tr><th>Nama</th><th>Jenis</th><th>Status</th><th>Keterangan</th></tr>{}</table>
<p><form class='inline' method='post' action='/setup'><input type='hidden' name='step' value='5'><button>Uji ulang semua & Lanjut</button></form></p>",
                head("Test integrations"),
                tests
            )
        }
        _ => format!(
            "{}<p>Setup selesai. TITEN siap digunakan: dashboard, alert, insiden, dan laporan tersedia di menu. Integrasi dapat diubah kapan saja melalui halaman Integrasi.</p>
<form method='post' action='/setup'><input type='hidden' name='step' value='6'><button>Selesai</button></form>",
            head("Finish setup")
        ),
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
        let it = {
            let conn = st.db.lock().unwrap();
            crate::integrations::by_type(&conn, "prometheus")
        };
        match it {
            None => None,
            Some(it) => Some(
                crate::integrations::prometheus_targets(&st.http, &st.data_dir, &it)
                    .await
                    .map_err(|e| e.to_string()),
            ),
        }
    };

    let (stats, buckets, inc_rows, recs, tech) = {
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
        let stats = format!(
            "<div class='stats'>
<div class='stat'><span class='stat-label'>Kesehatan infrastruktur</span><span class='stat-value {health_cls}'>{health_txt}</span><span class='stat-sub'>{critical} alert kritis aktif</span></div>
<div class='stat'><span class='stat-label'>Insiden aktif</span><span class='stat-value'>{active}</span><span class='stat-sub'>{unanalyzed} belum dianalisis</span></div>
<div class='stat'><span class='stat-label'>Alert kritis</span><span class='stat-value {}'>{critical}</span><span class='stat-sub'>{unacked} belum ditangani</span></div>
<div class='stat'><span class='stat-label'>Alert 24 jam terakhir</span><span class='stat-value'>{recent}</span><span class='stat-sub'>total {total_alerts} alert tercatat</span></div>
</div>",
            if critical > 0 { "bad" } else { "ok" }
        );

        let mut recs = String::new();
        if unacked > 0 {
            recs.push_str(&format!(
                "<li><a href='/alerts'>{unacked} alert belum ditangani</a> — periksa dan acknowledge agar tidak terlewat.</li>"
            ));
        }
        if unanalyzed > 0 {
            recs.push_str(&format!(
                "<li><a href='/incidents'>{unanalyzed} insiden belum dianalisis</a> — jalankan analisis RCA dari halaman insiden.</li>"
            ));
        }
        if recs.is_empty() {
            recs = "<li>Tidak ada tindakan yang mendesak saat ini.</li>".into();
        }

        let mut inc_html = String::from("<table><tr><th>Judul</th><th>Status</th><th>Severity</th><th>Dibuat</th></tr>");
        for i in crate::incidents::list(&conn).iter().take(6) {
            inc_html.push_str(&format!(
                "<tr><td><a href='/incidents/{}'>{}</a></td><td><span class='badge info'>{}</span></td><td><span class='badge {}'>{}</span></td><td>{}</td></tr>",
                i.id,
                esc(&i.title),
                esc(&i.status),
                if i.severity == "critical" { "bad" } else if i.severity == "warning" { "warn" } else { "info" },
                esc(&i.severity),
                esc(&fmt_ts(i.created_at)),
            ));
        }
        inc_html.push_str("</table>");
        let inc_html = if inc_html.contains("<tr><td>") {
            inc_html
        } else {
            "<p class='dim'>Belum ada insiden.</p>".to_string()
        };
        let inc_rows = inc_html;

        let tech = format!(
            "<details><summary>Detail teknis</summary><p>Query yang digunakan: <code>up</code> (Prometheus), endpoint <code>/api/v1/targets</code>. Jumlah alert di database: {total_alerts}.</p></details>"
        );
        (stats, buckets, inc_rows, recs, tech)
    };

    let chart = format!(
        "<section class='panel'><h2>Alert 24 jam terakhir</h2>{}<div class='chart-axis'><span>24 jam lalu</span><span>12 jam lalu</span><span>sekarang</span></div><p class='dim'>{} alert dalam 24 jam · puncak {} alert/jam</p></section>",
        bar_chart(&buckets),
        buckets.iter().sum::<i64>(),
        buckets.iter().copied().max().unwrap_or(0)
    );

    // panel kesehatan host + tabel target
    let (hosts_panel, health_panel) = match &targets {
        None => (
            "<section class='panel'><h2>Host yang dipantau</h2><p class='dim'>Belum tersambung — hubungkan Prometheus untuk melihat host dan kesehatan layanan.</p><a class='btn-link' href='/integrations'>Hubungkan Prometheus</a></section>".to_string(),
            "<section class='panel'><h2>Kesehatan host</h2><p class='dim'>Belum ada sumber data host.</p></section>".to_string(),
        ),
        Some(Err(e)) => (
            format!(
                "<section class='panel'><h2>Host yang dipantau</h2><p class='err'>{}</p></section>",
                esc(e)
            ),
            "<section class='panel'><h2>Kesehatan host</h2><p class='err'>Prometheus tidak dapat dihubungi.</p></section>".to_string(),
        ),
        Some(Ok(t)) => {
            let up = t.iter().filter(|(_, _, h)| h == "up").count();
            let down = t.len() - up;
            if t.is_empty() {
                (
                    "<section class='panel'><h2>Host yang dipantau</h2><p class='dim'>Prometheus belum melaporkan target aktif.</p></section>".to_string(),
                    "<section class='panel'><h2>Kesehatan host</h2><p class='dim'>Belum ada target.</p></section>".to_string(),
                )
            } else {
                let total = t.len() as f32;
                let pct = up as f32 / total * 100.0;
                let mut rows = String::from("<table><tr><th>Host</th><th>Pekerjaan</th><th>Kesehatan</th></tr>");
                for (instance, job, health) in t.iter().take(50) {
                    let badge = if health == "up" {
                        "<span class='badge ok'>sehat</span>"
                    } else {
                        "<span class='badge bad'>bermasalah</span>"
                    };
                    rows.push_str(&format!(
                        "<tr><td>{}</td><td>{}</td><td>{badge}</td></tr>",
                        esc(instance),
                        esc(job)
                    ));
                }
                rows.push_str("</table>");
                let hosts_panel = format!("<section class='panel'><h2>Host yang dipantau</h2>{rows}</section>");
                let health_panel = format!(
                    "<section class='panel'><h2>Kesehatan host</h2>
<div class='donut' style='background:conic-gradient(var(--ok) 0 {pct:.1}%, var(--bad) {pct:.1}% 100%)'></div>
<div class='legend'><span><span class='dot' style='background:var(--ok)'></span>{up} sehat</span><span><span class='dot' style='background:var(--bad)'></span>{down} bermasalah</span></div></section>"
                );
                (hosts_panel, health_panel)
            }
        }
    };
    let recs_panel = format!("<section class='panel'><h2>Tindakan yang disarankan</h2><ul>{recs}</ul></section>");

    let body = format!(
        "{stats}{recs_panel}<div class='panels'>{chart}{health_panel}</div>
<div class='panels'><section class='panel'><h2>Insiden terbaru</h2>{inc_rows}</section>{hosts_panel}</div>{tech}"
    );

    Html(page("Dashboard", Some(&u), &body)).into_response()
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
    let where_sql = match filter {
        "belum" => "WHERE a.status='firing' AND a.acknowledged_at IS NULL",
        "kritis" => "WHERE a.severity='critical'",
        "selesai" => "WHERE a.acknowledged_at IS NOT NULL",
        _ => "",
    };
    let rows = {
        let conn = st.db.lock().unwrap();
        conn.prepare(&format!(
            "SELECT a.id,a.alertname,a.severity,a.labels_json,a.status,a.received_at,a.acknowledged_at,g.incident_id
             FROM alerts a LEFT JOIN alert_groups g ON a.group_id=g.id {where_sql}
             ORDER BY a.id DESC LIMIT 200"
        ))
        .and_then(|mut s| {
            s.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, Option<i64>>(6)?,
                    r.get::<_, Option<i64>>(7)?,
                ))
            })
            .map(|it| it.flatten().collect::<Vec<_>>())
        })
        .unwrap_or_default()
    };
    // jumlah per filter = ringkasan triage sekilas
    let counts = {
        let conn = st.db.lock().unwrap();
        let cnt = |cond: &str| -> i64 {
            conn.query_row(&format!("SELECT COUNT(*) FROM alerts a {cond}"), [], |r| r.get(0))
                .unwrap_or(0)
        };
        [
            cnt(""),
            cnt("WHERE a.status='firing' AND a.acknowledged_at IS NULL"),
            cnt("WHERE a.severity='critical'"),
            cnt("WHERE a.acknowledged_at IS NOT NULL"),
        ]
    };
    let chip = |key: &str, label: &str, n: i64| {
        format!(
            "<a class='chip{}' href='/alerts?f={}'>{} ({n})</a>",
            if filter == key { " active" } else { "" },
            key,
            label
        )
    };
    let mut body = format!(
        "<div class='chips'>{}</div><table><tr><th>Alert</th><th>Severity</th><th>Status</th><th>Diterima</th><th>Aksi</th></tr>",
        chip("semua", "Semua", counts[0])
            + &chip("belum", "Belum ditangani", counts[1])
            + &chip("kritis", "Kritis", counts[2])
            + &chip("selesai", "Sudah ditangani", counts[3])
    );
    for (id, name, sev, labels, status, received, ack, inc_id) in &rows {
        let badge = match sev.as_str() {
            "critical" => "<span class='badge bad'>critical</span>",
            "warning" => "<span class='badge warn'>warning</span>",
            _ => "<span class='badge info'>info</span>",
        };
        // host/pekerjaan langsung terlihat untuk triage (tanpa buka labels)
        let meta: Vec<String> = {
            let v: serde_json::Value = serde_json::from_str(labels).unwrap_or_default();
            ["instance", "job", "container", "pod"]
                .iter()
                .filter_map(|k| v[*k].as_str().map(|s| esc(s)))
                .collect()
        };
        let meta = if meta.is_empty() {
            String::new()
        } else {
            format!("<div class='sub'>{}</div>", meta.join(" · "))
        };
        let status_badge = if status == "firing" {
            "<span class='badge bad'>firing</span>"
        } else {
            "<span class='badge ok'>resolved</span>"
        };
        let ack_badge = if ack.is_some() {
            " <span class='badge ok'>ditangani</span>"
        } else {
            " <span class='badge warn'>belum ditangani</span>"
        };
        let mut aksi = if ack.is_some() {
            String::new()
        } else {
            format!("<form class='inline' method='post' action='/alerts/{id}/ack'><button>Acknowledge</button></form>")
        };
        if let Some(inc) = inc_id {
            aksi.push_str(&format!(
                " <a class='chip' href='/incidents/{inc}'>Buka insiden #{inc}</a>"
            ));
        }
        body.push_str(&format!(
            "<tr><td><b>{}</b>{meta}<details><summary>labels</summary><code>{}</code></details></td><td>{badge}</td><td>{status_badge}{ack_badge}</td><td>{}</td><td>{aksi}</td></tr>",
            esc(name),
            esc(labels),
            esc(&fmt_ts(*received)),
        ));
    }
    if rows.is_empty() {
        body.push_str("<tr><td colspan='5'>Tidak ada alert pada filter ini. Alert dari Alertmanager akan muncul di sini.</td></tr>");
    }
    body.push_str("</table>");
    Html(page("Alert", Some(&u), &body)).into_response()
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

pub async fn incidents_page(State(st): State<S>, headers: HeaderMap) -> Response {
    let u = match user_or_login(&st, &headers) {
        Ok(u) => u,
        Err(r) => return r,
    };
    let rows = {
        let conn = st.db.lock().unwrap();
        crate::incidents::list(&conn)
    };
    let mut body = String::from("\
        <details class='block'><summary><b>Buat insiden manual</b> — untuk gangguan yang diketahui tanpa alert</summary>\
        <form method='post' action='/incidents'>\
        <p><label>Judul <input name='title' required></label> \
        <label>Severity <select name='severity'><option>warning</option><option>critical</option><option>info</option></select></label></p>\
        <p><label>Catatan awal (opsional) <input name='note'></label> <button>Buat insiden</button></p></form></details>\
        <table><tr><th>Judul</th><th>Status</th><th>Severity</th><th>Mulai</th><th>Penanggung jawab</th></tr>");
    for i in &rows {
        body.push_str(&format!(
            "<tr><td><a href='/incidents/{}'>{}</a></td><td><span class='badge info'>{}</span></td><td><span class='badge {}'>{}</span></td><td>{}</td><td>{}</td></tr>",
            i.id,
            esc(&i.title),
            esc(&i.status),
            if i.severity == "critical" { "bad" } else if i.severity == "warning" { "warn" } else { "info" },
            esc(&i.severity),
            esc(&i.started_at.map(fmt_ts).unwrap_or_else(|| "-".into())),
            esc(i.assigned_name.as_deref().unwrap_or("-")),
        ));
    }
    if rows.is_empty() {
        body.push_str("<tr><td colspan='5'>Belum ada insiden.</td></tr>");
    }
    body.push_str("</table>");
    Html(page("Insiden", Some(&u), &body)).into_response()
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
    let body = {
        let conn = st.db.lock().unwrap();
        match build_incident_page(&conn, &st.data_dir, id, &q, &docker) {
            Some(b) => b,
            None => {
                return Html(page(
                    "Tidak ditemukan",
                    Some(&u),
                    "<p class='err'>Insiden tidak ditemukan.</p>",
                ))
                .into_response()
            }
        }
    };
    Html(page(&format!("Insiden #{id}"), Some(&u), &body)).into_response()
}

fn build_incident_page(
    conn: &rusqlite::Connection,
    data_dir: &std::path::Path,
    id: i64,
    q: &HashMap<String, String>,
    docker: &Option<Result<Vec<crate::integrations::Container>, String>>,
) -> Option<String> {
    let inc = crate::incidents::get(conn, id)?;
    let events = crate::incidents::events(conn, id);
    let (sections, recs) = crate::investigation::guided(conn, id);
    let ai_configured = !crate::db::setting(conn, "ai_base_url", "").is_empty();

    let mut body = format!(
        "<h2>{}</h2><p><span class='badge info'>{}</span> <span class='badge {}'>{}</span> — mulai {} · dibuat {}</p>{}",
        esc(&inc.title),
        esc(&inc.status),
        if inc.status == "closed" { "ok" } else { "warn" },
        esc(&inc.severity),
        esc(&inc.started_at.map(fmt_ts).unwrap_or_else(|| "-".into())),
        esc(&fmt_ts(inc.created_at)),
        notices(q),
    );

    if let Some(note) = &inc.resolution_note {
        body.push_str(&format!("<p><b>Catatan penyelesaian:</b> {}</p>", esc(note)));
    }

    // konteks investigasi dulu (deployment + asal alert), baru aksi
    let labels = incident_labels(conn, id);
    let start = inc.started_at.unwrap_or(inc.created_at);
    body.push_str(&deploy_panel(docker, &labels, start));

    // rantai alert → insiden (dari mana insiden ini berasal)
    {
        let mut rows = String::new();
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
                    let b = if sev == "critical" { "bad" } else if sev == "warning" { "warn" } else { "info" };
                    rows.push_str(&format!(
                        "<tr><td>{}</td><td><span class='badge {b}'>{}</span></td><td><span class='badge {}'>{}</span></td><td>{}</td></tr>",
                        esc(&name),
                        esc(&sev),
                        if st == "firing" { "bad" } else { "ok" },
                        esc(&st),
                        esc(&fmt_ts(at)),
                    ));
                }
            }
        }
        if !rows.is_empty() {
            body.push_str(&format!(
                "<h2>Alert terkait</h2><table><tr><th>Alert</th><th>Severity</th><th>Status</th><th>Diterima</th></tr>{rows}</table>"
            ));
        }
    }

    // aksi insiden
    let users: Vec<(i64, String)> = conn
        .prepare("SELECT id, username FROM users ORDER BY username")
        .and_then(|mut s| {
            s.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map(|it| it.flatten().collect())
        })
        .unwrap_or_default();
    let user_opts: String = users
        .iter()
        .map(|(uid, name)| {
            format!(
                "<option value='{uid}'{}>{}</option>",
                if Some(*uid) == inc.assigned_to { " selected" } else { "" },
                esc(name)
            )
        })
        .collect();

    if inc.status != "closed" {
        body.push_str(&format!(
            "<details class='block'><summary><b>Tindakan insiden</b> — status, penugasan, catatan, bukti, penutupan</summary>
<form method='post' action='/incidents/{id}'>
<input type='hidden' name='action' value='status'>
<p><label>Status <select name='status'>
<option value='open'{}>open</option><option value='investigating'{}>investigating</option><option value='resolved'{}>resolved</option>
</select></label> <button>Ubah status</button></p></form>
<form method='post' action='/incidents/{id}'>
<input type='hidden' name='action' value='assign'>
<p><label>Penanggung jawab <select name='assignee'><option value=''>— tidak ditugaskan —</option>{user_opts}</select></label> <button>Tugaskan</button></p></form>
<form method='post' action='/incidents/{id}'>
<input type='hidden' name='action' value='note'>
<p><label>Catatan <textarea name='note' required rows='2' cols='60'></textarea></label> <button>Tambah catatan</button></p></form>
<form method='post' action='/incidents/{id}'>
<input type='hidden' name='action' value='evidence'>
<p><label>Jenis <select name='kind'><option>metric</option><option>log</option><option>alert</option><option>link</option></select></label>
<label>Referensi (query, URL, dsb.) <input name='ref' required></label></p>
<p><label>Ringkasan bukti <input name='summary' required></label> <button>Lampirkan bukti</button></p></form>
<form method='post' action='/incidents/{id}'>
<input type='hidden' name='action' value='close'>
<p><label>Catatan penyelesaian (wajib) <input name='resolution_note' required></label> <button>Tutup insiden</button></p></form></details>",
            if inc.status == "open" { " selected" } else { "" },
            if inc.status == "investigating" { " selected" } else { "" },
            if inc.status == "resolved" { " selected" } else { "" },
        ));
    }

    // timeline
    body.push_str("<h2>Timeline</h2><table><tr><th>Waktu</th><th>Jenis</th><th>Ringkasan</th><th>Bukti</th></tr>");
    for e in &events {
        body.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td class='wrap'>{}</td><td><details><summary>detail</summary><code>{}</code></details></td></tr>",
            esc(&fmt_ts(e.occurred_at)),
            esc(&e.kind),
            esc(&e.summary),
            esc(&e.evidence_ref),
        ));
    }
    if events.is_empty() {
        body.push_str("<tr><td colspan='4'>Belum ada peristiwa.</td></tr>");
    }
    body.push_str("</table>");

    // investigasi terpandu
    body.push_str("<h2>Investigasi terpandu</h2>");
    for s in sections {
        let badge = if s.known { "<span class='badge ok'>diketahui</span>" } else { "<span class='badge warn'>belum diketahui</span>" };
        body.push_str(&format!(
            "<p><b>{}</b> {badge}<br>{}</p>",
            esc(&s.question),
            esc(&s.answer)
        ));
    }

    // rekomendasi
    body.push_str("<h2>Rekomendasi tindakan</h2>");
    if recs.is_empty() {
        body.push_str("<p>Tidak ada rekomendasi saat ini.</p>");
    }
    for r in &recs {
        body.push_str(&format!(
            "<div class='card'><p><b>Apa:</b> {}</p><p><b>Mengapa:</b> {}</p><p><b>Bukti:</b> {}</p><p><b>Risiko:</b> {}</p><p><b>Cara verifikasi:</b> {}</p></div>",
            esc(&r.apa), esc(&r.mengapa), esc(&r.bukti), esc(&r.risiko), esc(&r.verifikasi)
        ));
    }

    // RCA
    body.push_str("<h2>Analisis RCA</h2>");
    let analysis = crate::incidents::latest_analysis(conn, id);
    match &analysis {
        None => {
            if ai_configured {
                body.push_str(&format!(
                    "<form method='post' action='/incidents/{id}/analyze'><button>Jalankan analisis RCA</button></form>"
                ));
            } else {
                body.push_str("<p class='err'>Analisis AI tidak tersedia — layanan AI (lokal Ollama/llama.cpp atau API eksternal) belum dikonfigurasi. Konfigurasikan di halaman Integrasi. Operasi lain tetap dapat digunakan.</p>");
            }
        }
        Some((model, result, at)) => {
            body.push_str(&format!(
                "<p>Model: <code>{}</code> — {} <form class='inline' method='post' action='/incidents/{id}/analyze'><button>Perbarui analisis</button></form></p>",
                esc(model),
                esc(&fmt_ts(*at))
            ));
            body.push_str(&format!(
                "<div class='card'><b>Ringkasan masalah</b><p>{}</p></div>",
                esc(result["ringkasan"].as_str().unwrap_or("-"))
            ));
            let fakta: String = result["fakta"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|x| format!("<li>{}</li>", esc(x.as_str().unwrap_or(""))))
                        .collect()
                })
                .unwrap_or_default();
            body.push_str(&format!("<p><b>Fakta yang ditemukan:</b></p><ul>{fakta}</ul>"));
            body.push_str("<p><b>Kemungkinan penyebab:</b></p>");
            if let Some(causes) = result["kemungkinan_penyebab"].as_array() {
                for (idx, c) in causes.iter().enumerate() {
                    let label = c["label"].as_str().unwrap_or("dugaan");
                    let badge = if label == "terkonfirmasi" {
                        "<span class='badge ok'>terkonfirmasi</span>"
                    } else {
                        "<span class='badge warn'>dugaan</span>"
                    };
                    let claim = if c["klaim_tanpa_bukti"].as_bool().unwrap_or(false) {
                        " <span class='badge bad'>klaim tanpa bukti</span>"
                    } else {
                        ""
                    };
                    let bukti: String = c["bukti_pendukung"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|x| format!("<li>{}</li>", esc(x.as_str().unwrap_or(""))))
                                .collect()
                        })
                        .unwrap_or_default();
                    let confirm = if label != "terkonfirmasi" && inc.status != "closed" {
                        format!("<form class='inline' method='post' action='/incidents/{id}'><input type='hidden' name='action' value='confirm_cause'><input type='hidden' name='index' value='{idx}'><button>Konfirmasi penyebab</button></form>")
                    } else {
                        String::new()
                    };
                    body.push_str(&format!(
                        "<div class='card'><p><b>{}</b> {badge}{claim}</p><p>Bukti pendukung:</p><ul>{bukti}</ul>{confirm}</div>",
                        esc(c["penyebab"].as_str().unwrap_or("-"))
                    ));
                }
            }
            let contra: String = result["bukti_bertentangan"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|x| format!("<li>{}</li>", esc(x.as_str().unwrap_or(""))))
                        .collect()
                })
                .unwrap_or_default();
            let steps: String = result["langkah_pemeriksaan"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .map(|x| format!("<li>{}</li>", esc(x.as_str().unwrap_or(""))))
                        .collect()
                })
                .unwrap_or_default();
            body.push_str(&format!(
                "<p><b>Bukti yang bertentangan:</b></p><ul>{contra}</ul><p><b>Langkah pemeriksaan selanjutnya:</b></p><ul>{steps}</ul>"
            ));
        }
    }

    body.push_str(&format!(
        "<h2>Laporan</h2><p><a href='/incidents/{id}/report.html'>Unduh laporan HTML</a> · <a href='/incidents/{id}/report.json'>Unduh laporan JSON</a></p>"
    ));

    // detail teknis (progressive disclosure)
    let labels: String = {
        let mut out = String::new();
        for e in &events {
            if e.evidence_ref != "{}" {
                out.push_str(&format!("<li><code>{}</code></li>", esc(&e.evidence_ref)));
            }
        }
        if out.is_empty() {
            out = "<li>belum ada</li>".into();
        }
        out
    };
    body.push_str(&format!(
        "<details><summary>Detail teknis</summary><p>Referensi bukti (JSON mentah):</p><ul>{labels}</ul><p>Query investigasi memakai endpoint read-only Prometheus HTTP API dan Loki HTTP API.</p></details>"
    ));
    let _ = data_dir;
    Some(body)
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
        let it = {
            let conn = st.db.lock().unwrap();
            crate::integrations::by_type(&conn, "prometheus")
        };
        match it {
            Some(it) => {
                match crate::integrations::prometheus_query(&st.http, &st.data_dir, &it, "up").await {
                    Ok(summary) => format!("Bukti metrik (PromQL `up`): {summary}\n"),
                    Err(e) => format!("Bukti metrik tidak tersedia: {e}\n"),
                }
            }
            None => String::new(),
        }
    };
    // bukti log dari Loki (opsional) — label + rentang waktu insiden
    let log_evidence = {
        let it = {
            let conn = st.db.lock().unwrap();
            crate::integrations::by_type(&conn, "loki")
        };
        match it {
            Some(it) => {
                let selector = format!(r#"{{job=~".+"}}"#);
                match crate::integrations::loki_query(
                    &st.http,
                    &st.data_dir,
                    &it,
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
            None => String::new(),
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
    let (rows, ai_base, ai_model, ai_mode, window) = {
        let conn = st.db.lock().unwrap();
        let rows = crate::integrations::list(&conn)
            .iter()
            .map(|it| {
                let badge = match it.health_status.as_str() {
                    "ok" => "<span class='badge ok'>terhubung</span>",
                    "bad" => "<span class='badge bad'>bermasalah</span>",
                    _ => "<span class='badge info'>belum diuji</span>",
                };
                let enabled = if it.enabled {
                    String::new()
                } else {
                    " <span class='badge warn'>dinonaktifkan</span>".to_string()
                };
                let checked = it
                    .last_check_at
                    .map(fmt_ts)
                    .unwrap_or_else(|| "belum pernah".into());
                let err = it
                    .last_error
                    .as_deref()
                    .map(|e| format!("<div class='sub'>{}</div>", esc(e)))
                    .unwrap_or_default();
                format!(
                    "<tr><td><b>{}</b><div class='sub'>{}</div></td><td><code>{}</code></td><td>{badge}{enabled}{err}</td><td>{}</td>
<td><form class='inline' method='post' action='/integrations/{}/test'><button>Uji</button></form>
<form class='inline' method='post' action='/integrations/{}/enable'><button>Aktifkan</button></form>
<form class='inline' method='post' action='/integrations/{}/disable'><button>Nonaktifkan</button></form></td></tr>",
                    esc(&it.name),
                    esc(&it.kind),
                    esc(&it.url),
                    esc(&checked),
                    it.id, it.id, it.id,
                )
            })
            .collect::<String>();
        (
            rows,
            crate::db::setting(&conn, "ai_base_url", ""),
            crate::db::setting(&conn, "ai_model", ""),
            crate::db::setting(&conn, "ai_mode", "lokal"),
            crate::db::setting(&conn, "group_window_secs", "300"),
        )
    };
    let host = host_of(&headers);
    let rows = if rows.is_empty() {
        "<tr><td colspan='5'>Belum ada sumber data. Mulai dari Alertmanager webhook di bawah, lalu Prometheus untuk metrik.</td></tr>".to_string()
    } else {
        rows
    };

    let body = format!(
        "{}
<h2>Alur data</h2>
<p class='dim'>TITEN adalah lapisan intelijen di atas monitoring yang sudah ada — bukan pengganti:</p>
<ul class='dim'>
<li><b>Alertmanager → TITEN</b>: alert dikirim via webhook, lalu dikelompokkan menjadi insiden</li>
<li><b>Prometheus → TITEN</b>: dibaca read-only (metrik, status host, bukti investigasi)</li>
<li><b>Loki → TITEN</b>: dibaca read-only (log untuk investigasi)</li>
<li><b>Docker → TITEN</b>: dibaca read-only (konteks deployment container)</li>
<li><b>AI (opsional)</b>: data insiden dikirim ke model hanya saat Anda meminta analisis RCA</li>
</ul>
<h2>Webhook Alertmanager</h2>
<p class='dim'>Salin konfigurasi berikut ke <code>alertmanager.yml</code> agar alert masuk ke TITEN.</p>
<pre>{}</pre>
<table><tr><th>Sumber</th><th>Endpoint</th><th>Status</th><th>Terakhir diuji</th><th>Aksi</th></tr>{rows}</table>
<details class='block'><summary><b>Tambah / ubah integrasi</b></summary>
<form method='post' action='/integrations'>
<p><label>Jenis <select name='type'><option value='prometheus'>Prometheus</option><option value='loki'>Loki</option><option value='alertmanager'>Alertmanager</option><option value='docker'>Docker</option></select></label>
<label>Nama <input name='name' required></label></p>
<p><label>URL (<code>http(s)://…</code>; untuk Docker: <code>unix:///var/run/docker.sock</code>) <input name='url' required placeholder='http://layanan:port'></label></p>
<p><label>Kredensial (opsional, <code>user:pass</code> atau token — dikosongkan bila tidak diubah) <input name='credential'></label></p>
<p><button>Simpan</button></p></form>
</details>
<details class='block'><summary><b>AI (opsional)</b> — untuk analisis RCA</summary>
<form method='post' action='/integrations'>
<input type='hidden' name='type' value='ai'>
<p><label>Mode <select name='ai_mode'><option value='lokal'{}>Lokal (Ollama / llama.cpp)</option><option value='eksternal'{}>API eksternal (OpenAI-compatible, berbayar)</option></select></label></p>
<p><label>URL <input name='url' value='{}' placeholder='http://localhost:11434'></label></p>
<p><label>Model <input name='name' value='{}' placeholder='llama3'></label></p>
<p><label>API key (mode eksternal; kosongkan bila tidak diubah) <input name='api_key' type='password' autocomplete='new-password'></label></p>
<p><label>Jendela pengelompokan alert (detik) <input name='window' value='{}'></label></p>
<p><button>Simpan pengaturan</button></p></form>
<p class='dim'>Mode eksternal mengirim data insiden ke penyedia pihak ketiga; mode lokal menjaga data tetap di server Anda. Kredensial disimpan terenkripsi dan tidak ditampilkan kembali.</p>
</details>",
        notices(&q),
        esc(&format!(
            "receivers:\n  - name: 'titen'\n    webhook_configs:\n      - url: '{host}/webhook/alertmanager'\n\nroute:\n  receiver: 'titen'"
        )),
        if ai_mode == "lokal" { " selected" } else { "" },
        if ai_mode == "eksternal" { " selected" } else { "" },
        esc(&ai_base),
        esc(&ai_model),
        esc(&window),
    );
    Html(page("Integrasi", Some(&u), &body)).into_response()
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
    let mut table = String::from("<table><tr><th>Username</th><th>Peran</th><th>Dibuat</th></tr>");
    for (name, role, at) in &rows {
        table.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(name),
            esc(role),
            esc(&fmt_ts(*at))
        ));
    }
    table.push_str("</table>");
    let body = format!(
        "{}
<h2>Tambah pengguna</h2>
<form class='block' method='post' action='/users'>
<p><label>Username <input name='username' required minlength='3'></label>
<label>Peran <select name='role'><option>operator</option><option>admin</option></select></label></p>
<p><label>Password (min. 8 karakter) <input name='password' type='password' required minlength='8'></label> <button>Tambah</button></p></form>
{table}",
        notices(&q)
    );
    Html(page("Pengguna", Some(&u), &body)).into_response()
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
    body: String,
) -> Response {
    let token_expected = {
        let conn = st.db.lock().unwrap();
        crate::db::setting(&conn, "webhook_token", "")
    };
    if !token_expected.is_empty() {
        let got = headers
            .get("x-titen-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if got != token_expected {
            return (StatusCode::FORBIDDEN, "token webhook tidak valid").into_response();
        }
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
