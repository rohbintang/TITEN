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

/// Semua sumber aktif untuk satu jenis (multi-sumber: mis. banyak Prometheus).
pub fn all_by_type(conn: &Connection, kind: &str) -> Vec<Integration> {
    let mut stmt = match conn.prepare(&format!(
        "SELECT {COLS} FROM integrations WHERE type=?1 AND enabled=1 ORDER BY id"
    )) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    stmt.query_map([kind], row_to_int)
        .map(|it| it.flatten().collect())
        .unwrap_or_default()
}

/// Simpan integrasi: UPDATE bila (type,url) sudah ada, selain itu INSERT sumber baru
/// (boleh banyak sumber per jenis). `credential` Some("") = tidak diubah; Some(isi) = ganti; None = hapus.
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
    let ok_url = url.starts_with("http://")
        || url.starts_with("https://")
        || (kind == "docker" && url.starts_with("unix://"));
    if !ok_url {
        return Err(if kind == "docker" {
            "URL harus diawali unix:// (mis. unix:///var/run/docker.sock) atau http(s)://"
        } else {
            "URL harus diawali http:// atau https://"
        }
        .into());
    }
    let existing = conn
        .query_row(
            &format!("SELECT {COLS} FROM integrations WHERE type=?1 AND url=?2"),
            params![kind, url],
            row_to_int,
        )
        .ok();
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
        "docker" => "/_ping",
        _ => "/-/healthy",
    };
    if it.kind == "docker" {
        return docker_api(client, data_dir, it, path)
            .await
            .map(|_| "Koneksi berhasil".into());
    }
    let url = format!("{}{}", it.url, path);
    let resp = authed(client.get(&url), cred.as_deref())
        .timeout(std::time::Duration::from_secs(8))
        .send()
        .await
        .map_err(|e| format!("tidak dapat dihubungi: {e}"))?;
    if resp.status().is_success() {
        if it.kind != "prometheus" {
            return Ok("Koneksi berhasil".into());
        }
        // bukti data, bukan sekadar ping: query instan `up`
        let qurl = format!("{}/api/v1/query", it.url);
        let qresp = authed(client.get(&qurl).query(&[("query", "up")]), cred.as_deref())
            .timeout(std::time::Duration::from_secs(8))
            .send()
            .await
            .map_err(|e| format!("metrik tidak dapat diambil: {e}"))?;
        if !qresp.status().is_success() {
            return Err(format!(
                "query metrik menjawab status {} — periksa Prometheus",
                qresp.status()
            ));
        }
        let v: serde_json::Value = qresp
            .json()
            .await
            .map_err(|e| format!("jawaban Prometheus tidak valid ({e})"))?;
        let n = v["data"]["result"].as_array().map(|a| a.len()).unwrap_or(0);
        return Ok(if n > 0 {
            format!("Terhubung — {n} sampel metrik terbaru diterima")
        } else {
            "Terhubung tapi 0 sampel — periksa target Prometheus".into()
        });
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

/// Target dari SEMUA sumber Prometheus, dedupe (instance, job).
pub async fn prometheus_targets_all(
    client: &reqwest::Client,
    data_dir: &Path,
    its: &[Integration],
) -> Result<Vec<(String, String, String)>, String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut err = None;
    for it in its {
        match prometheus_targets(client, data_dir, it).await {
            Ok(ts) => {
                for t in ts {
                    if seen.insert((t.0.clone(), t.1.clone())) {
                        out.push(t);
                    }
                }
            }
            Err(e) => err = Some(e),
        }
    }
    if out.is_empty() {
        if let Some(e) = err {
            return Err(e);
        }
    }
    Ok(out)
}

/// Query PromQL: coba tiap sumber berurutan sampai satu sukses (failover).
pub async fn prometheus_query_any(
    client: &reqwest::Client,
    data_dir: &Path,
    its: &[Integration],
    query: &str,
) -> Result<String, String> {
    let mut last = Err("tidak ada sumber Prometheus".to_string());
    for it in its {
        last = prometheus_query(client, data_dir, it, query).await;
        if last.is_ok() {
            break;
        }
    }
    last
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

/// Query log: coba tiap sumber Loki berurutan sampai satu sukses (failover).
pub async fn loki_query_any(
    client: &reqwest::Client,
    data_dir: &Path,
    its: &[Integration],
    query: &str,
    start: i64,
    end: i64,
) -> Result<String, String> {
    let mut last = Err("tidak ada sumber Loki".to_string());
    for it in its {
        last = loki_query(client, data_dir, it, query, start, end).await;
        if last.is_ok() {
            break;
        }
    }
    last
}

// ---------- Docker (read-only) ----------

#[derive(Debug, Clone)]
pub struct Container {
    pub name: String,
    pub image: String,
    pub status: String,
    pub created: i64,
    pub labels: std::collections::BTreeMap<String, String>,
}

/// GET minimal ke Docker Engine API.
/// - `unix:///path/docker.sock` → klien HTTP/1.0 di atas Unix socket (respons dijamin
///   tidak chunked dan ditutup setelah body, jadi cukup baca sampai EOF).
/// - `http(s)://...` → lewat reqwest.
/// # ponytail: klien tulis-tangan untuk endpoint JSON sesekali; ganti connector unix bila
/// nanti butuh banyak endpoint Docker (streaming log dsb.).
async fn docker_api(
    client: &reqwest::Client,
    data_dir: &Path,
    it: &Integration,
    path: &str,
) -> Result<String, String> {
    if let Some(sock) = it.url.strip_prefix("unix://") {
        return unix_get(sock, path).await;
    }
    let cred = credential(data_dir, it);
    let url = format!("{}{}", it.url, path);
    let resp = authed(client.get(&url), cred.as_deref())
        .timeout(std::time::Duration::from_secs(8))
        .send()
        .await
        .map_err(|e| format!("Docker tidak dapat dihubungi: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("Docker API menjawab status {}", resp.status()));
    }
    resp.text()
        .await
        .map_err(|e| format!("jawaban Docker tidak terbaca: {e}"))
}

#[cfg(unix)]
async fn unix_get(sock: &str, path: &str) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fut = async {
        let mut s = tokio::net::UnixStream::connect(sock)
            .await
            .map_err(|e| format!("tidak dapat terhubung ke socket {sock}: {e}"))?;
        let req = format!("GET {path} HTTP/1.0\r\nHost: docker\r\nAccept: application/json\r\n\r\n");
        s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&buf).to_string();
        let (head, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_str(), ""));
        let first = head.lines().next().unwrap_or("");
        if !first.contains(" 200") {
            return Err(format!("Docker API menjawab: {first}"));
        }
        Ok(body.to_string())
    };
    tokio::time::timeout(std::time::Duration::from_secs(8), fut)
        .await
        .map_err(|_| "Docker API tidak merespon dalam 8 detik".to_string())?
}

#[cfg(not(unix))]
async fn unix_get(_sock: &str, _path: &str) -> Result<String, String> {
    Err("Unix socket hanya didukung di Linux".into())
}

/// Daftar container (read-only). `all=true` agar container berhenti tetap terlihat.
pub async fn docker_containers(
    client: &reqwest::Client,
    data_dir: &Path,
    it: &Integration,
) -> Result<Vec<Container>, String> {
    let body = docker_api(client, data_dir, it, "/containers/json?all=true").await?;
    let v: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("jawaban Docker tidak valid: {e}"))?;
    let arr = v
        .as_array()
        .ok_or_else(|| "jawaban Docker tidak valid (bukan daftar)".to_string())?;
    Ok(arr
        .iter()
        .map(|c| Container {
            name: c["Names"][0]
                .as_str()
                .unwrap_or("-")
                .trim_start_matches('/')
                .to_string(),
            image: c["Image"].as_str().unwrap_or("-").to_string(),
            status: c["Status"].as_str().unwrap_or("-").to_string(),
            created: c["Created"].as_i64().unwrap_or(0),
            labels: c["Labels"]
                .as_object()
                .map(|o| {
                    o.iter()
                        .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                        .collect()
                })
                .unwrap_or_default(),
        })
        .collect())
}

/// Daftar container: coba tiap sumber Docker berurutan sampai satu sukses (failover).
pub async fn docker_containers_any(
    client: &reqwest::Client,
    data_dir: &Path,
    its: &[Integration],
) -> Result<Vec<Container>, String> {
    let mut last = Err("tidak ada sumber Docker".to_string());
    for it in its {
        last = docker_containers(client, data_dir, it).await;
        if last.is_ok() {
            break;
        }
    }
    last
}

/// Label alert yang relevan untuk pencocokan container.
const MATCH_KEYS: [&str; 7] = [
    "instance",
    "hostname",
    "container",
    "container_name",
    "pod",
    "service",
    "app",
];

/// Cari container yang cocok dengan label alert (case-insensitive, port dibuang).
/// # ponytail: pencocokan eksak terhadap nama/nilai label — cukup untuk MVP; fuzzy
/// similarity masuk saat korelasi Phase 3.
pub fn match_container<'a>(
    cs: &'a [Container],
    labels: &std::collections::BTreeMap<String, String>,
) -> Vec<&'a Container> {
    let norm = |s: &str| {
        s.rsplit_once(':')
            .filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
            .map(|(h, _)| h)
            .unwrap_or(s)
            .trim()
            .to_lowercase()
    };
    let cands: Vec<String> = MATCH_KEYS
        .iter()
        .filter_map(|k| labels.get(*k))
        .map(|v| norm(v))
        .filter(|v| !v.is_empty())
        .collect();
    cs.iter()
        .filter(|c| {
            let mut hay: Vec<String> = c
                .labels
                .values()
                .chain(c.labels.keys())
                .chain(std::iter::once(&c.name))
                .map(|s| norm(s))
                .collect();
            hay.push(norm(&c.image.split(':').next().unwrap_or("").to_string()));
            cands.iter().any(|cand| hay.iter().any(|h| h == cand))
        })
        .collect()
}

/// Ringkasan konteks deployment untuk konteks analisis RCA (teks polos).
pub fn context_summary(
    cs: &[Container],
    labels: &std::collections::BTreeMap<String, String>,
) -> String {
    let m = match_container(cs, labels);
    if m.is_empty() {
        return String::new();
    }
    let parts: Vec<String> = m
        .iter()
        .take(3)
        .map(|c| {
            format!(
                "{} (image {}, {}, dibuat {})",
                c.name,
                c.image,
                c.status,
                crate::web::fmt_ts(c.created)
            )
        })
        .collect();
    format!("Konteks deployment: {}\n", parts.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cont(name: &str, image: &str, labels: &[(&str, &str)]) -> Container {
        Container {
            name: name.into(),
            image: image.into(),
            status: "Up 2 hours".into(),
            created: 0,
            labels: labels
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn match_container_dasar() {
        let cs = vec![
            cont("web-1", "repo/web:1.2", &[("com.docker.compose.service", "web")]),
            cont("db-1", "postgres:15", &[]),
        ];
        let mut lbl = std::collections::BTreeMap::new();
        // instance dengan port → cocok ke nama container
        lbl.insert("instance".into(), "web-1:9100".into());
        assert_eq!(match_container(&cs, &lbl).len(), 1);
        assert_eq!(match_container(&cs, &lbl)[0].name, "web-1");
        // nama container eksplisit → cocok
        let mut lbl2 = std::collections::BTreeMap::new();
        lbl2.insert("container_name".into(), "db-1".into());
        assert_eq!(match_container(&cs, &lbl2)[0].name, "db-1");
        // nilai label compose → cocok
        let mut lbl3 = std::collections::BTreeMap::new();
        lbl3.insert("service".into(), "web".into());
        assert_eq!(match_container(&cs, &lbl3).len(), 1);
        // tidak ada yang cocok
        let mut lbl4 = std::collections::BTreeMap::new();
        lbl4.insert("instance".into(), "tidak-ada:8080".into());
        assert!(match_container(&cs, &lbl4).is_empty());
    }
}

/// Pemeriksaan koneksi berkala → kesehatan koneksi (auto-recover saat pulih).
/// # ponytail: lock tidak ditahan saat await (future harus Send); cukup untuk beban MVP.
pub async fn check_health(st: &crate::AppState) {
    let items: Vec<Integration> = {
        let conn = st.db.lock().unwrap();
        list(&conn).into_iter().filter(|i| i.enabled).collect()
    };
    for it in items {
        // satu jalur uji untuk semua jenis (termasuk Docker unix socket)
        let result = test(&st.http, &st.data_dir, &it).await;
        let (status, err) = match result {
            Ok(_) => ("ok".to_string(), None),
            Err(e) => ("bad".to_string(), Some(e)),
        };
        let conn = st.db.lock().unwrap();
        conn.execute(
            "UPDATE integrations SET health_status=?2,last_check_at=?3,last_error=?4 WHERE id=?1",
            params![it.id, status, crate::db::now(), err],
        )
        .ok();
    }
}
