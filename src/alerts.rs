use rusqlite::{params, Connection};
use std::collections::BTreeMap;

#[derive(serde::Deserialize)]
pub struct WebhookPayload {
    #[serde(default)]
    pub alerts: Vec<WebhookAlert>,
}

#[derive(serde::Deserialize)]
pub struct WebhookAlert {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
    #[serde(rename = "startsAt", default)]
    pub starts_at: Option<String>,
    #[serde(rename = "endsAt", default)]
    pub ends_at: Option<String>,
}

fn r(e: rusqlite::Error) -> String {
    e.to_string()
}

/// Terima payload Alertmanager: normalisasi → dedup → grouping → insiden dari grup kritis.
pub fn ingest(conn: &Connection, payload: &WebhookPayload) -> Result<Vec<i64>, String> {
    let mut incidents = Vec::new();
    let nowv = crate::db::now();
    let window: i64 = crate::db::setting(conn, "group_window_secs", "300")
        .parse()
        .unwrap_or(300);

    for a in &payload.alerts {
        let name = a
            .labels
            .get("alertname")
            .cloned()
            .unwrap_or_else(|| "alert".into());
        let severity = a
            .labels
            .get("severity")
            .cloned()
            .unwrap_or_else(|| "warning".into());
        let status = a.status.clone().unwrap_or_else(|| "firing".into());
        let fp = fingerprint(&name, &a.labels);
        let starts = a.starts_at.as_deref().and_then(parse_rfc3339);
        let ends = a.ends_at.as_deref().and_then(parse_rfc3339);
        let labels_json = serde_json::to_string(&a.labels).unwrap_or_else(|_| "{}".into());
        let ann_json = serde_json::to_string(&a.annotations).unwrap_or_else(|_| "{}".into());

        // dedup: alert identik yang masih aktif tidak membuat entri baru
        let existing: Option<(i64, Option<i64>)> = conn
            .query_row(
                "SELECT id, group_id FROM alerts WHERE fingerprint=?1 AND status='firing' ORDER BY id DESC LIMIT 1",
                params![fp],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();

        if let Some((id, gid)) = existing {
            if status == "resolved" {
                conn.execute(
                    "UPDATE alerts SET status='resolved', ends_at=?2 WHERE id=?1",
                    params![id, ends.unwrap_or(nowv)],
                )
                .map_err(r)?;
            } else {
                conn.execute(
                    "UPDATE alerts SET received_at=?2 WHERE id=?1",
                    params![id, nowv],
                )
                .map_err(r)?;
            }
            if let Some(g) = gid {
                if let Some(inc) = incident_of_group(conn, g) {
                    add_event(conn, inc, "alert", ends.unwrap_or(nowv), &format!("Alert {name}: {status}"));
                }
            }
            continue;
        }

        conn.execute(
            "INSERT INTO alerts(fingerprint,source,alertname,severity,labels_json,annotations_json,status,starts_at,ends_at,received_at)
             VALUES(?1,'alertmanager',?2,?3,?4,?5,?6,?7,?8,?9)",
            params![fp, name, severity, labels_json, ann_json, status, starts, ends, nowv],
        )
        .map_err(r)?;
        let alert_id = conn.last_insert_rowid();

        if status != "firing" {
            continue;
        }

        // grouping: host/layanan sama dalam jendela waktu
        let key = group_key(&a.labels);
        let g: Option<(i64, Option<i64>)> = conn
            .query_row(
                "SELECT id, incident_id FROM alert_groups WHERE group_key=?1 AND created_at > ?2 ORDER BY id DESC LIMIT 1",
                params![key, nowv - window],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .ok();
        let (group_id, incident_id) = match g {
            Some(x) => x,
            None => {
                conn.execute(
                    "INSERT INTO alert_groups(group_key,created_at) VALUES(?1,?2)",
                    params![key, nowv],
                )
                .map_err(r)?;
                (conn.last_insert_rowid(), None)
            }
        };
        conn.execute(
            "UPDATE alerts SET group_id=?2 WHERE id=?1",
            params![alert_id, group_id],
        )
        .map_err(r)?;

        if severity == "critical" && incident_id.is_none() {
            let title = format!("{name} pada {key}");
            let started = starts.unwrap_or(nowv);
            conn.execute(
                "INSERT INTO incidents(title,status,severity,started_at,created_at) VALUES(?1,'open','critical',?2,?3)",
                params![title, started, nowv],
            )
            .map_err(r)?;
            let inc_id = conn.last_insert_rowid();
            conn.execute(
                "UPDATE alert_groups SET incident_id=?2 WHERE id=?1",
                params![group_id, inc_id],
            )
            .map_err(r)?;
            add_event(conn, inc_id, "alert", started, &format!("Alert kritis: {name}"));
            // alert grup sebelumnya ikut menjadi kronologi insiden
            if let Ok(mut stmt) =
                conn.prepare("SELECT alertname, severity, starts_at FROM alerts WHERE group_id=?1 AND id != ?2")
            {
                if let Ok(rows) = stmt.query_map(params![group_id, alert_id], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<i64>>(2)?))
                }) {
                    for (n2, s2, t2) in rows.flatten() {
                        add_event(conn, inc_id, "alert", t2.unwrap_or(started), &format!("Alert terkait: {n2} ({s2})"));
                    }
                }
            }
            incidents.push(inc_id);
        } else if let Some(inc_id) = incident_id {
            add_event(
                conn,
                inc_id,
                "alert",
                starts.unwrap_or(nowv),
                &format!("Alert terkait: {name} ({severity})"),
            );
        }
    }
    Ok(incidents)
}

pub fn add_event(conn: &Connection, incident_id: i64, kind: &str, at: i64, summary: &str) {
    conn.execute(
        "INSERT INTO incident_events(incident_id,kind,occurred_at,summary,evidence_ref_json) VALUES(?1,?2,?3,?4,'{}')",
        params![incident_id, kind, at, summary],
    )
    .ok();
}

fn incident_of_group(conn: &Connection, group_id: i64) -> Option<i64> {
    conn.query_row(
        "SELECT incident_id FROM alert_groups WHERE id=?1",
        [group_id],
        |row| row.get(0),
    )
    .ok()
    .flatten()
}

/// # ponytail: DefaultHasher hanya untuk dedup dalam satu database (tidak persisten lintas versi) — cukup untuk MVP.
fn fingerprint(name: &str, labels: &BTreeMap<String, String>) -> String {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut h = DefaultHasher::new();
    name.hash(&mut h);
    for (k, v) in labels {
        k.hash(&mut h);
        v.hash(&mut h);
    }
    format!("{:016x}", h.finish())
}

/// # ponytail: grouping rule-based sederhana (host/layanan + jendela waktu); upgrade path: similarity scoring (Phase 3).
fn group_key(labels: &BTreeMap<String, String>) -> String {
    let mut parts: Vec<String> = Vec::new();
    for k in ["host", "instance", "pod", "service", "job", "namespace"] {
        if let Some(v) = labels.get(k) {
            let v = v.split(':').next().unwrap_or(v);
            parts.push(format!("{k}={v}"));
            if parts.len() == 2 {
                break;
            }
        }
    }
    if parts.is_empty() {
        "lainnya".into()
    } else {
        parts.join("|")
    }
}

/// Parse "YYYY-MM-DDTHH:MM:SS[.sss][Z]" ke epoch detik (UTC). Sentinel 0001- = None.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 19 || s.starts_with("0001-") {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let mo: i64 = s.get(5..7)?.parse().ok()?;
    let d: i64 = s.get(8..10)?.parse().ok()?;
    let h: i64 = s.get(11..13)?.parse().ok()?;
    let mi: i64 = s.get(14..16)?.parse().ok()?;
    let se: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + se)
}

// Howard Hinnant, "chrono-Compatible Low-Level Date Algorithms".
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mem() -> Connection {
        let c = Connection::open_in_memory().unwrap();
        crate::db::init_schema(&c).unwrap();
        c
    }

    fn mk(name: &str, host: &str, sev: &str) -> WebhookAlert {
        let mut labels = BTreeMap::new();
        labels.insert("alertname".into(), name.into());
        labels.insert("host".into(), host.into());
        labels.insert("severity".into(), sev.into());
        WebhookAlert {
            status: Some("firing".into()),
            labels,
            annotations: BTreeMap::new(),
            starts_at: Some("2026-12-26T10:00:00Z".into()),
            ends_at: None,
        }
    }

    #[test]
    fn dedup_grouping_dan_insiden_kritis() {
        let c = mem();
        let p1 = WebhookPayload {
            alerts: vec![mk("HighCPU", "web1", "warning")],
        };
        let inc1 = ingest(&c, &p1).unwrap();
        assert!(inc1.is_empty(), "alert warning tidak langsung jadi insiden");
        ingest(&c, &p1).unwrap();
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1, "alert identik harus terdedup");

        let p2 = WebhookPayload {
            alerts: vec![mk("DiskFull", "web1", "critical")],
        };
        let inc2 = ingest(&c, &p2).unwrap();
        assert_eq!(inc2.len(), 1, "alert kritis harus membuat insiden");
        let g: i64 = c
            .query_row("SELECT COUNT(*) FROM alert_groups", [], |r| r.get(0))
            .unwrap();
        assert_eq!(g, 1, "host sama dalam jendela waktu = satu grup");
        let title: String = c
            .query_row("SELECT title FROM incidents", [], |r| r.get(0))
            .unwrap();
        assert!(title.contains("web1"), "judul insiden memuat host: {title}");
        let ev: i64 = c
            .query_row("SELECT COUNT(*) FROM incident_events", [], |r| r.get(0))
            .unwrap();
        assert_eq!(ev, 2, "tiap alert grup masuk timeline insiden");
    }

    #[test]
    fn waktu_rfc3339_roundtrip() {
        let t = parse_rfc3339("2026-12-26T10:00:00Z").unwrap();
        assert_eq!(crate::web::fmt_ts(t), "2026-12-26 17:00 WIB"); // default tz 7 = hasil lama
        assert_eq!(crate::web::fmt_ts_offset(t, 0), "2026-12-26 10:00 UTC+0");
        assert_eq!(crate::web::fmt_ts_offset(t, -5), "2026-12-26 05:00 UTC-5");
        assert_eq!(
            parse_rfc3339("2026-12-26T10:00:00.123456789Z"),
            Some(t),
            "subdetik harus diabaikan"
        );
        assert!(parse_rfc3339("0001-01-01T00:00:00Z").is_none(), "sentinel endsAt");
    }
}
