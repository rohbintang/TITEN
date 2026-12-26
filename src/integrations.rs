use rusqlite::{params, Connection};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Integration {
    pub id: i64,
    pub kind: String,
    pub name: String,
    pub url: String,
    pub credentials_enc: Option<String>,
    pub enabled: bool,
    pub health_status: String,
    pub last_check_at: Option<i64>,
    pub last_error: Option<String>,
}

fn row_to_int(row: &rusqlite::Row) -> rusqlite::Result<Integration> {
    Ok(Integration {
        id: row.get(0)?,
        kind: row.get(1)?,
        name: row.get(2)?,
        url: row.get(3)?,
        credentials_enc: row.get(4)?,
        enabled: row.get::<_, i64>(5)? != 0,
        health_status: row.get(6)?,
        last_check_at: row.get(7)?,
        last_error: row.get(8)?,
    })
}

const COLS: &str = "id,type,name,url,credentials_enc,enabled,health_status,last_check_at,last_error";

pub fn list(conn: &Connection) -> Vec<Integration> {
    let mut stmt = match conn.prepare(&format!("SELECT {COLS} FROM integrations ORDER BY id")) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([], row_to_int)
        .map(|it| it.flatten().collect())
        .unwrap_or_default()
}

pub fn get(conn: &Connection, id: i64) -> Option<Integration> {
    conn.query_row(
        &format!("SELECT {COLS} FROM integrations WHERE id=?1"),
        [id],
        row_to_int,
    )
    .ok()
}

pub fn by_type(conn: &Connection, kind: &str) -> Option<Integration> {
    conn.query_row(
        &format!("SELECT {COLS} FROM integrations WHERE type=?1 ORDER BY id LIMIT 1"),
        [kind],
        row_to_int,
    )
    .ok()
}

/// Simpan/ubah integrasi per jenis (satu per jenis pada MVP).
/// `credential` Some("") = tidak diubah; Some(isi) = ganti; None = hapus.
pub fn upsert(
    conn: &Connection,
    data_dir: &Path,
    kind: &str,
    name: &str,
    url: &str,
    credential: Option<&str>,
) -> Result<i64, String> {
    let url = url.trim().trim_end_matches('/').to_string();
    if url.is_empty() {
        return Err("URL tidak boleh kosong".into());
    }
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("URL harus diawali http:// atau https://".into());
    }
    let existing = by_type(conn, kind);
    let enc: Option<String> = match credential {
        None => None,
        Some("") => existing.as_ref().and_then(|e| e.credentials_enc.clone()),
        Some(p) => Some(crate::security::encrypt(data_dir, p)),
    };
    match existing {
        Some(e) => {
            conn.execute(
                "UPDATE integrations SET name=?2,url=?3,credentials_enc=?4 WHERE id=?1",
                params![e.id, name, url, enc],
            )
            .map_err(|e| e.to_string())?;
            Ok(e.id)
        }
        None => {
            conn.execute(
                "INSERT INTO integrations(type,name,url,credentials_enc,enabled) VALUES(?1,?2,?3,?4,1)",
                params![kind, name, url, enc],
            )
            .map_err(|e| e.to_string())?;
            Ok(conn.last_insert_rowid())
        }
    }
}

pub fn set_enabled(conn: &Connection, id: i64, enabled: bool) {
    conn.execute(
        "UPDATE integrations SET enabled=?2 WHERE id=?1",
        params![id, enabled as i64],
    )
    .ok();
}

pub fn credential(data_dir: &Path, it: &Integration) -> Option<String> {
    it.credentials_enc
        .as_deref()
        .and_then(|enc| crate::security::decrypt(data_dir, enc).ok())
}

fn authed(req: reqwest::RequestBuilder, cred: Option<&str>) -> reqwest::RequestBuilder {
    match cred {
        Some(c) if c.contains(':') => {
            let (u, p) = c.split_once(':').unwrap_or((c, ""));
            req.basic_auth(u, Some(p))
        }
        Some(c) => req.bearer_auth(c),
        None => req,
    }
}

/// Uji koneksi sesuai jenis integrasi. Mengembalikan pesan sukses bahasa sederhana.
pub async fn test(
    client: &reqwest::Client,
    data_dir: &Path,
    it: &Integration,
) -> Result<String, String> {
    let cred = credential(data_dir, it);
    let path = match it.kind.as_str() {
        "prometheus" => "/api/v1/status/buildinfo",
        "loki" => "/ready",
        _ => "/-/healthy",
    };
    let url = format!("{}{}", it.url, path);
    let resp = authed(client.get(&url), cred.as_deref())
        .timeout(std::time::Duration::from_secs(8))
        .send()
        .await
        .map_err(|e| format!("tidak dapat dihubungi: {e}"))?;
    if resp.status().is_success() {
        Ok("Koneksi berhasil".into())
    } else {
        Err(format!(
            "layanan menjawab status {} — periksa URL dan status layanan",
            resp.status()
        ))
    }
}

pub async fn prometheus_targets(
    client: &reqwest::Client,
    data_dir: &Path,
    it: &Integration,
) -> Result<Vec<(String, String, String)>, String> {
    let cred = credential(data_dir, it);
    let url = format!("{}/api/v1/targets", it.url);
    let resp = authed(client.get(&url), cred.as_deref())
        .timeout(std::time::Duration::from_secs(8))
        .send()
        .await
        .map_err(|e| format!("OpsMind tidak dapat mengambil data dari Prometheus ({e})"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "OpsMind tidak dapat mengambil data dari Prometheus (status {})",
            resp.status()
        ));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("jawaban Prometheus tidak valid ({e})"))?;
    let mut out = Vec::new();
    if let Some(arr) = v["data"]["activeTargets"].as_array() {
        for t in arr {
            let labels = &t["labels"];
            let instance = labels["instance"].as_str().unwrap_or("-").to_string();
            let job = labels["job"].as_str().unwrap_or("-").to_string();
            let health = t["health"].as_str().unwrap_or("unknown").to_string();
            out.push((instance, job, health));
        }
    }
    Ok(out)
}

/// Query PromQL untuk bukti (read-only). Hasil = ringkasan nilai untuk evidence.
pub async fn prometheus_query(
    client: &reqwest::Client,
    data_dir: &Path,
    it: &Integration,
    query: &str,
) -> Result<String, String> {
    let cred = credential(data_dir, it);
    let url = format!("{}/api/v1/query", it.url);
    let resp = authed(client.get(&url).query(&[("query", query)]), cred.as_deref())
        .timeout(std::time::Duration::from_secs(8))
        .send()
        .await
        .map_err(|e| format!("OpsMind tidak dapat mengambil data dari Prometheus ({e})"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "OpsMind tidak dapat mengambil data dari Prometheus (status {})",
            resp.status()
        ));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("jawaban Prometheus tidak valid ({e})"))?;
    Ok(match v["data"]["result"].as_array() {
        Some(arr) if !arr.is_empty() => {
            let samples: Vec<String> = arr
                .iter()
                .take(20)
                .map(|s| {
                    let m = s["metric"].to_string();
                    let val = s["value"][1].as_str().unwrap_or("?");
                    format!("{m} = {val}")
                })
                .collect();
            format!("{} sampel: {}", arr.len(), samples.join("; "))
        }
        _ => "0 sampel (tidak ada data)".to_string(),
    })
}

/// Query log LogQL untuk bukti (read-only).
pub async fn loki_query(
    client: &reqwest::Client,
    data_dir: &Path,
    it: &Integration,
    query: &str,
    start: i64,
    end: i64,
) -> Result<String, String> {
    let cred = credential(data_dir, it);
    let url = format!("{}/loki/api/v1/query_range", it.url);
    let resp = authed(
        client.get(&url).query(&[
            ("query", query.to_string()),
            ("start", format!("{start}000000000")),
            ("end", format!("{end}000000000")),
            ("limit", "50".to_string()),
        ]),
        cred.as_deref(),
    )
    .timeout(std::time::Duration::from_secs(10))
    .send()
    .await
    .map_err(|e| format!("OpsMind tidak dapat mengambil data dari Loki ({e})"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "OpsMind tidak dapat mengambil data dari Loki (status {})",
            resp.status()
        ));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("jawaban Loki tidak valid ({e})"))?;
    let mut lines = Vec::new();
    if let Some(results) = v["data"]["result"].as_array() {
        for r in results {
            if let Some(vals) = r["values"].as_array() {
                for row in vals {
                    if let Some(line) = row[1].as_str() {
                        lines.push(line.to_string());
                    }
                }
            }
        }
    }
    Ok(if lines.is_empty() {
        "tidak ada log pada rentang waktu tersebut".to_string()
    } else {
        lines.truncate(50);
        lines.join("\n")
    })
}

/// Pemeriksaan koneksi berkala → kesehatan koneksi (auto-recover saat pulih).
/// # ponytail: lock tidak ditahan saat await (future harus Send); cukup untuk beban MVP.
pub async fn check_health(st: &crate::AppState) {
    let items: Vec<(Integration, Option<String>)> = {
        let conn = st.db.lock().unwrap();
        list(&conn)
            .into_iter()
            .filter(|i| i.enabled)
            .map(|i| {
                let cred = credential(&st.data_dir, &i);
                (i, cred)
            })
            .collect()
    };
    for (it, cred) in items {
        let path = match it.kind.as_str() {
            "prometheus" => "/api/v1/status/buildinfo",
            "loki" => "/ready",
            _ => "/-/healthy",
        };
        let url = format!("{}{}", it.url, path);
        let result = authed(st.http.get(&url), cred.as_deref())
            .timeout(std::time::Duration::from_secs(8))
            .send()
            .await;
        let (status, err) = match result {
            Ok(resp) if resp.status().is_success() => ("ok".to_string(), None),
            Ok(resp) => (
                "bad".to_string(),
                Some(format!("layanan menjawab status {}", resp.status())),
            ),
            Err(e) => ("bad".to_string(), Some(format!("tidak dapat dihubungi: {e}"))),
        };
        let conn = st.db.lock().unwrap();
        conn.execute(
            "UPDATE integrations SET health_status=?2,last_check_at=?3,last_error=?4 WHERE id=?1",
            params![it.id, status, crate::db::now(), err],
        )
        .ok();
    }
}
