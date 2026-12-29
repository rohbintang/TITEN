use rusqlite::{params, Connection};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn open(data_dir: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open(data_dir.join("titen.db"))?;
    conn.pragma_update(None, "journal_mode", "WAL").ok();
    conn.pragma_update(None, "busy_timeout", 5000).ok();
    init_schema(&conn)?;
    Ok(conn)
}

pub fn init_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(SCHEMA)
}

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions(
  token TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS integrations(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL,
  name TEXT NOT NULL,
  url TEXT NOT NULL,
  credentials_enc TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  health_status TEXT NOT NULL DEFAULT 'unknown',
  last_check_at INTEGER,
  last_error TEXT
);
CREATE TABLE IF NOT EXISTS alert_groups(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  group_key TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  incident_id INTEGER
);
CREATE TABLE IF NOT EXISTS alerts(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fingerprint TEXT NOT NULL,
  source TEXT NOT NULL,
  alertname TEXT NOT NULL,
  severity TEXT NOT NULL,
  labels_json TEXT NOT NULL,
  annotations_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL,
  starts_at INTEGER,
  ends_at INTEGER,
  received_at INTEGER NOT NULL,
  group_id INTEGER,
  acknowledged_by INTEGER,
  acknowledged_at INTEGER
);
CREATE TABLE IF NOT EXISTS incidents(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open',
  severity TEXT NOT NULL,
  started_at INTEGER,
  assigned_to INTEGER,
  resolution_note TEXT,
  created_at INTEGER NOT NULL,
  closed_at INTEGER
);
CREATE TABLE IF NOT EXISTS incident_events(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  occurred_at INTEGER NOT NULL,
  summary TEXT NOT NULL,
  evidence_ref_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS ai_analyses(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  model TEXT NOT NULL,
  result_json TEXT NOT NULL,
  evidence_ref_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS audit_log(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  action TEXT NOT NULL,
  subject TEXT NOT NULL,
  at INTEGER NOT NULL,
  meta_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_alerts_fp ON alerts(fingerprint, status);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_events_incident ON incident_events(incident_id);
CREATE INDEX IF NOT EXISTS idx_alerts_received ON alerts(received_at);
CREATE INDEX IF NOT EXISTS idx_alerts_group ON alerts(group_id);
CREATE INDEX IF NOT EXISTS idx_groups_key ON alert_groups(group_key, created_at);
CREATE INDEX IF NOT EXISTS idx_groups_incident ON alert_groups(incident_id);
CREATE INDEX IF NOT EXISTS idx_incidents_created ON incidents(created_at);
"#;

/// Escape wildcard LIKE (\ % _) supaya pencarian pengguna tidak jadi pola tak sengaja.
/// Dipasangkan dengan klausa `LIKE ? ESCAPE '\'`.
pub fn like_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

pub fn setting(conn: &Connection, key: &str, default: &str) -> String {
    conn.query_row("SELECT value FROM settings WHERE key=?1", [key], |r| r.get(0))
        .unwrap_or_else(|_| default.to_string())
}

pub fn set_setting(conn: &Connection, key: &str, value: &str) {
    conn.execute(
        "INSERT OR REPLACE INTO settings(key,value) VALUES(?1,?2)",
        params![key, value],
    )
    .ok();
}

/// Hapus alert/insiden lebih tua dari retensi (epoch detik). Panggil berkala dari health_loop.
pub fn purge_old(conn: &Connection, retention_days: i64) -> rusqlite::Result<usize> {
    let cutoff = now() - retention_days.max(0) * 86400;
    let old_inc = "incident_id IN (SELECT id FROM incidents WHERE created_at < ?1)";
    let mut n = conn.execute(&format!("DELETE FROM incident_events WHERE {old_inc}"), [cutoff])?;
    n += conn.execute(&format!("DELETE FROM ai_analyses WHERE {old_inc}"), [cutoff])?;
    n += conn.execute(
        &format!("DELETE FROM alert_groups WHERE created_at < ?1 OR {old_inc}"),
        [cutoff],
    )?;
    n += conn.execute("DELETE FROM alerts WHERE received_at < ?1", [cutoff])?;
    n += conn.execute("DELETE FROM incidents WHERE created_at < ?1", [cutoff])?;
    Ok(n)
}

/// KPI operasional (rerata) yang dihitung dari data alert & insiden tersimpan.
#[derive(Default)]
pub struct Kpi {
    pub mtta_secs: Option<i64>,
    pub mttr_secs: Option<i64>,
    pub mtbf_secs: Option<i64>,
    pub noise_per_incident: Option<f64>,
    pub top_offenders: Vec<(String, i64)>,
}

/// MTTA/MTTR/MTBF + rasio alert per insiden + sumber alert teratas.
/// Semua dihitung dari kolom yang sudah ada — tanpa agregat tambahan.
pub fn kpi(conn: &Connection) -> Kpi {
    let avg = |sql: &str| -> Option<i64> {
        conn.query_row(sql, [], |r| r.get::<_, Option<i64>>(0))
            .ok()
            .flatten()
    };
    let mtta_secs = avg(
        "SELECT CAST(AVG(acknowledged_at - received_at) AS INTEGER) FROM alerts WHERE acknowledged_at IS NOT NULL",
    );
    let mttr_secs = avg(
        "SELECT CAST(AVG(closed_at - started_at) AS INTEGER) FROM incidents WHERE closed_at IS NOT NULL AND started_at IS NOT NULL",
    );
    let count = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap_or(0) };
    let alerts = count("SELECT COUNT(*) FROM alerts");
    let incidents = count("SELECT COUNT(*) FROM incidents");

    // MTBF = rerata selang antar insiden berurutan.
    let mut starts = Vec::new();
    if let Ok(mut s) = conn
        .prepare("SELECT started_at FROM incidents WHERE started_at IS NOT NULL ORDER BY started_at")
    {
        if let Ok(rows) = s.query_map([], |r| r.get::<_, i64>(0)) {
            starts.extend(rows.flatten());
        }
    }
    let mtbf_secs = if starts.len() >= 2 {
        Some((starts[starts.len() - 1] - starts[0]) / (starts.len() as i64 - 1))
    } else {
        None
    };

    let noise_per_incident = if incidents > 0 {
        Some(alerts as f64 / incidents as f64)
    } else {
        None
    };

    let mut top_offenders = Vec::new();
    if let Ok(mut s) = conn.prepare(
        "SELECT alertname, COUNT(*) c FROM alerts GROUP BY alertname ORDER BY c DESC LIMIT 5",
    ) {
        if let Ok(rows) = s.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))) {
            top_offenders.extend(rows.flatten());
        }
    }

    Kpi {
        mtta_secs,
        mttr_secs,
        mtbf_secs,
        noise_per_incident,
        top_offenders,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purge_old_hapus_data_lama_saja() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let old = now() - 100 * 86400;
        let fresh = now();
        for (sql, p) in [
            ("INSERT INTO incidents(id,title,status,severity,created_at) VALUES(1,'lama','open','high',?1)", old),
            ("INSERT INTO incidents(id,title,status,severity,created_at) VALUES(2,'baru','open','high',?1)", fresh),
            ("INSERT INTO incident_events(incident_id,kind,occurred_at,summary) VALUES(1,'alert',?1,'x')", old),
            ("INSERT INTO ai_analyses(incident_id,created_at,model,result_json) VALUES(1,?1,'m','{}')", old),
            ("INSERT INTO alert_groups(id,group_key,created_at,incident_id) VALUES(1,'g-lama',?1,1)", old),
            ("INSERT INTO alert_groups(id,group_key,created_at,incident_id) VALUES(2,'g-baru',?1,2)", fresh),
            ("INSERT INTO alerts(fingerprint,source,alertname,severity,labels_json,status,received_at,group_id) VALUES('f1','web','A','high','{}','firing',?1,1)", old),
            ("INSERT INTO alerts(fingerprint,source,alertname,severity,labels_json,status,received_at,group_id) VALUES('f2','web','B','high','{}','firing',?1,2)", fresh),
        ] {
            conn.execute(sql, params![p]).unwrap();
        }

        purge_old(&conn, 90).unwrap();

        let cnt = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
        assert_eq!(cnt("SELECT COUNT(*) FROM incidents"), 1);
        assert_eq!(cnt("SELECT COUNT(*) FROM incident_events"), 0);
        assert_eq!(cnt("SELECT COUNT(*) FROM ai_analyses"), 0);
        assert_eq!(cnt("SELECT COUNT(*) FROM alert_groups"), 1);
        assert_eq!(cnt("SELECT COUNT(*) FROM alert_groups WHERE id=2"), 1);
        assert_eq!(cnt("SELECT COUNT(*) FROM alerts"), 1);
        assert_eq!(cnt("SELECT COUNT(*) FROM alerts WHERE fingerprint='f2'"), 1);
    }

    #[test]
    fn kpi_menghitung_mttr_mtta_mtbf_dan_noise() {
        let conn = Connection::open_in_memory().unwrap();
        init_schema(&conn).unwrap();
        let t = now();
        // 2 insiden tertutup: durasi 60 & 120 -> MTTR 90; selang mulai 300 -> MTBF 300.
        conn.execute(
            "INSERT INTO incidents(id,title,status,severity,started_at,created_at,closed_at) VALUES(1,'a','closed','critical',?1,?1,?2)",
            params![t, t + 60],
        ).unwrap();
        conn.execute(
            "INSERT INTO incidents(id,title,status,severity,started_at,created_at,closed_at) VALUES(2,'b','closed','critical',?1,?1,?2)",
            params![t + 300, t + 420],
        ).unwrap();
        // 1 alert di-ack 30 dtk setelah diterima -> MTTA 30; noise 1 alert / 2 insiden = 0.5.
        conn.execute(
            "INSERT INTO alerts(fingerprint,source,alertname,severity,labels_json,status,received_at,acknowledged_at) VALUES('f','web','HighCPU','critical','{}','firing',?1,?2)",
            params![t, t + 30],
        ).unwrap();
        let k = kpi(&conn);
        assert_eq!(k.mttr_secs, Some(90));
        assert_eq!(k.mtta_secs, Some(30));
        assert_eq!(k.mtbf_secs, Some(300));
        assert_eq!(k.noise_per_incident, Some(0.5));
        assert_eq!(k.top_offenders, vec![("HighCPU".to_string(), 1)]);
    }
}
