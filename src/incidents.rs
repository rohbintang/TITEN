use rusqlite::{params, Connection};
use serde_json::json;

#[derive(Debug, Clone)]
pub struct Incident {
    pub id: i64,
    pub title: String,
    pub status: String,
    pub severity: String,
    pub started_at: Option<i64>,
    pub assigned_to: Option<i64>,
    pub assigned_name: Option<String>,
    pub resolution_note: Option<String>,
    pub created_at: i64,
    pub closed_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub kind: String,
    pub occurred_at: i64,
    pub summary: String,
    pub evidence_ref: String,
}

fn row_inc(row: &rusqlite::Row) -> rusqlite::Result<Incident> {
    Ok(Incident {
        id: row.get(0)?,
        title: row.get(1)?,
        status: row.get(2)?,
        severity: row.get(3)?,
        started_at: row.get(4)?,
        assigned_to: row.get(5)?,
        assigned_name: row.get(6)?,
        resolution_note: row.get(7)?,
        created_at: row.get(8)?,
        closed_at: row.get(9)?,
    })
}

const COLS: &str = "i.id,i.title,i.status,i.severity,i.started_at,i.assigned_to,u.username,i.resolution_note,i.created_at,i.closed_at";
const JOIN: &str = "FROM incidents i LEFT JOIN users u ON u.id=i.assigned_to";

pub fn list(conn: &Connection) -> Vec<Incident> {
    conn.prepare(&format!("SELECT {COLS} {JOIN} ORDER BY i.created_at DESC LIMIT 100"))
        .and_then(|mut s| {
            s.query_map([], row_inc)
                .map(|it| it.flatten().collect::<Vec<_>>())
        })
        .unwrap_or_default()
}

/// Cari insiden (judul LIKE, wildcard di-escape) + pagination: (baris, total).
pub fn search_page(conn: &Connection, q: &str, limit: i64, offset: i64) -> (Vec<Incident>, i64) {
    let (w, like) = if q.trim().is_empty() {
        (String::new(), None)
    } else {
        (
            "WHERE i.title LIKE ?1 ESCAPE '\\'".to_string(),
            Some(format!("%{}%", crate::db::like_escape(q.trim()))),
        )
    };
    let total: i64 = {
        let sql = format!("SELECT COUNT(*) FROM incidents i {w}");
        match &like {
            Some(l) => conn.query_row(&sql, params![l], |r| r.get(0)),
            None => conn.query_row(&sql, [], |r| r.get(0)),
        }
        .unwrap_or(0)
    };
    let rows = {
        let sql = format!(
            "SELECT {COLS} {JOIN} {w} ORDER BY i.created_at DESC LIMIT {limit} OFFSET {offset}"
        );
        match conn.prepare(&sql) {
            Ok(mut s) => {
                let r = match &like {
                    Some(l) => s.query_map(params![l], row_inc),
                    None => s.query_map([], row_inc),
                };
                r.map(|it| it.flatten().collect::<Vec<_>>()).unwrap_or_default()
            }
            Err(_) => Vec::new(),
        }
    };
    (rows, total)
}

pub fn get(conn: &Connection, id: i64) -> Option<Incident> {
    conn.query_row(
        &format!("SELECT {COLS} {JOIN} WHERE i.id=?1"),
        [id],
        row_inc,
    )
    .ok()
}

pub fn events(conn: &Connection, id: i64) -> Vec<Event> {
    conn.prepare("SELECT id,kind,occurred_at,summary,evidence_ref_json FROM incident_events WHERE incident_id=?1 ORDER BY occurred_at, id")
        .and_then(|mut s| {
            s.query_map([id], |row| {
                Ok(Event {
                    kind: row.get(1)?,
                    occurred_at: row.get(2)?,
                    summary: row.get(3)?,
                    evidence_ref: row.get(4)?,
                })
            })
            .map(|it| it.flatten().collect::<Vec<_>>())
        })
        .unwrap_or_default()
}

fn ev(conn: &Connection, incident_id: i64, kind: &str, at: i64, summary: &str, evidence: serde_json::Value) {
    conn.execute(
        "INSERT INTO incident_events(incident_id,kind,occurred_at,summary,evidence_ref_json) VALUES(?1,?2,?3,?4,?5)",
        params![incident_id, kind, at, summary, evidence.to_string()],
    )
    .ok();
}

pub fn create(conn: &Connection, title: &str, severity: &str, note: Option<&str>) -> Result<i64, String> {
    let title = title.trim();
    if title.is_empty() {
        return Err("Judul insiden tidak boleh kosong".into());
    }
    if !["info", "warning", "critical"].contains(&severity) {
        return Err("Severity harus info, warning, atau critical".into());
    }
    let nowv = crate::db::now();
    conn.execute(
        "INSERT INTO incidents(title,status,severity,started_at,created_at) VALUES(?1,'open',?2,?3,?3)",
        params![title, severity, nowv],
    )
    .map_err(|e| e.to_string())?;
    let id = conn.last_insert_rowid();
    ev(conn, id, "action", nowv, "Insiden dibuat manual oleh operator", json!({}));
    if let Some(n) = note {
        if !n.trim().is_empty() {
            ev(conn, id, "note", nowv, n.trim(), json!({}));
        }
    }
    Ok(id)
}

pub fn set_status(conn: &Connection, id: i64, status: &str, user: &crate::security::User) -> Result<(), String> {
    if !["open", "investigating", "resolved"].contains(&status) {
        return Err("Status tidak dikenal".into());
    }
    let n = conn
        .execute(
            "UPDATE incidents SET status=?2 WHERE id=?1",
            params![id, status],
        )
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("Insiden tidak ditemukan".into());
    }
    ev(
        conn,
        id,
        "action",
        crate::db::now(),
        &format!("Status diubah menjadi {status} oleh {}", user.username),
        json!({}),
    );
    Ok(())
}

pub fn assign(conn: &Connection, id: i64, assignee: Option<i64>, user: &crate::security::User) -> Result<(), String> {
    conn.execute(
        "UPDATE incidents SET assigned_to=?2 WHERE id=?1",
        params![id, assignee],
    )
    .map_err(|e| e.to_string())?;
    let who = match assignee {
        Some(uid) => conn
            .query_row("SELECT username FROM users WHERE id=?1", [uid], |r| r.get::<_, String>(0))
            .unwrap_or_else(|_| uid.to_string()),
        None => "tidak ditugaskan".into(),
    };
    ev(
        conn,
        id,
        "action",
        crate::db::now(),
        &format!("Insiden ditugaskan ke {who} oleh {}", user.username),
        json!({}),
    );
    Ok(())
}

pub fn add_note(conn: &Connection, id: i64, text: &str, user: &crate::security::User) -> Result<(), String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Catatan tidak boleh kosong".into());
    }
    ev(
        conn,
        id,
        "note",
        crate::db::now(),
        &format!("{}: {}", user.username, text),
        json!({}),
    );
    Ok(())
}

pub fn add_evidence(
    conn: &Connection,
    id: i64,
    kind: &str,
    reference: &str,
    summary: &str,
    user: &crate::security::User,
) -> Result<(), String> {
    let kind = match kind {
        "metric" | "log" | "alert" | "link" => kind,
        _ => return Err("Jenis bukti tidak dikenal".into()),
    };
    let reference = reference.trim();
    if reference.is_empty() {
        return Err("Referensi bukti tidak boleh kosong".into());
    }
    ev(
        conn,
        id,
        kind,
        crate::db::now(),
        &format!("Bukti ditambahkan oleh {}: {}", user.username, summary.trim()),
        json!({"ref": reference}),
    );
    Ok(())
}

pub fn close(conn: &Connection, id: i64, note: &str, user: &crate::security::User) -> Result<(), String> {
    let note = note.trim();
    if note.is_empty() {
        return Err("Catatan penyelesaian wajib diisi sebelum insiden ditutup".into());
    }
    let n = conn
        .execute(
            "UPDATE incidents SET status='closed', resolution_note=?2, closed_at=?3 WHERE id=?1",
            params![id, note, crate::db::now()],
        )
        .map_err(|e| e.to_string())?;
    if n == 0 {
        return Err("Insiden tidak ditemukan".into());
    }
    ev(
        conn,
        id,
        "action",
        crate::db::now(),
        &format!("Insiden ditutup oleh {}", user.username),
        json!({}),
    );
    Ok(())
}

pub fn latest_analysis(conn: &Connection, id: i64) -> Option<(String, serde_json::Value, i64)> {
    conn.query_row(
        "SELECT model, result_json, created_at FROM ai_analyses WHERE incident_id=?1 ORDER BY id DESC LIMIT 1",
        [id],
        |row| {
            let model: String = row.get(0)?;
            let raw: String = row.get(1)?;
            let at: i64 = row.get(2)?;
            Ok((model, serde_json::from_str(&raw).unwrap_or(json!({})), at))
        },
    )
    .ok()
}

pub fn save_analysis(
    conn: &Connection,
    id: i64,
    model: &str,
    result: &serde_json::Value,
    evidence: &serde_json::Value,
) {
    conn.execute(
        "INSERT INTO ai_analyses(incident_id,created_at,model,result_json,evidence_ref_json) VALUES(?1,?2,?3,?4,?5)",
        params![id, crate::db::now(), model, result.to_string(), evidence.to_string()],
    )
    .ok();
}

/// Label dugaan → terkonfirmasi oleh operator (dengan dasar konfirmasi dicatat).
pub fn confirm_cause(conn: &Connection, id: i64, index: usize, user: &crate::security::User) -> Result<(), String> {
    let (model, mut result, _) = latest_analysis(conn, id).ok_or("Belum ada analisis RCA")?;
    let causes = result["kemungkinan_penyebab"]
        .as_array_mut()
        .ok_or("Analisis tidak memuat kemungkinan penyebab")?;
    let c = causes.get_mut(index).ok_or("Penyebab tidak ditemukan")?;
    c["label"] = json!("terkonfirmasi");
    c["dikonfirmasi_oleh"] = json!(user.username);
    save_analysis(conn, id, &model, &result, &json!({}));
    ev(
        conn,
        id,
        "action",
        crate::db::now(),
        &format!("Kemungkinan penyebab dikonfirmasi oleh {}", user.username),
        json!({}),
    );
    Ok(())
}
