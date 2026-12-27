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
}
