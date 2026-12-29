use rusqlite::Connection;

/// Laporan insiden dalam JSON terstruktur (ringkasan, bukti, timeline, RCA, catatan penyelesaian).
pub fn incident_json(conn: &Connection, id: i64) -> Result<serde_json::Value, String> {
    let inc = crate::incidents::get(conn, id).ok_or("Insiden tidak ditemukan")?;
    let events = crate::incidents::events(conn, id);
    let analysis = crate::incidents::latest_analysis(conn, id);
    let (sections, recs) = crate::investigation::guided(conn, id);
    let na = "belum tersedia".to_string();
    let k = crate::db::kpi(conn);
    let top: Vec<serde_json::Value> = k
        .top_offenders
        .iter()
        .map(|(n, c)| serde_json::json!({ "alertname": n, "jumlah": c }))
        .collect();

    let timeline: Vec<serde_json::Value> = events
        .iter()
        .map(|e| {
            serde_json::json!({
                "waktu": crate::web::fmt_ts(e.occurred_at),
                "jenis": e.kind,
                "ringkasan": e.summary,
                "bukti": serde_json::from_str::<serde_json::Value>(&e.evidence_ref).unwrap_or(serde_json::json!({})),
            })
        })
        .collect();
    let bukti: Vec<serde_json::Value> = events
        .iter()
        .filter(|e| e.evidence_ref != "{}" && !e.evidence_ref.is_empty())
        .map(|e| {
            serde_json::json!({
                "waktu": crate::web::fmt_ts(e.occurred_at),
                "ringkasan": e.summary,
                "referensi": serde_json::from_str::<serde_json::Value>(&e.evidence_ref).unwrap_or(serde_json::json!({})),
            })
        })
        .collect();

    Ok(serde_json::json!({
        "id": inc.id,
        "judul": inc.title,
        "status": inc.status,
        "severity": inc.severity,
        "waktu_mulai": inc.started_at.map(crate::web::fmt_ts).unwrap_or_else(|| na.clone()),
        "waktu_selesai": inc.closed_at.map(crate::web::fmt_ts).unwrap_or_else(|| na.clone()),
        "ringkasan_masalah": sections.first().map(|s| s.answer.clone()).unwrap_or_else(|| na.clone()),
        "bukti_teknis": bukti,
        "timeline": timeline,
        "analisis_rca": analysis.map(|(model, result, at)| serde_json::json!({
            "model": model,
            "waktu": crate::web::fmt_ts(at),
            "hasil": result,
        })),
        "catatan_penyelesaian": inc.resolution_note.unwrap_or_else(|| na.clone()),
        "pertanyaan_panduan": sections.iter().map(|s| serde_json::json!({
            "pertanyaan": s.question, "jawaban": s.answer, "diketahui": s.known,
        })).collect::<Vec<_>>(),
        "rekomendasi": recs.iter().map(|r| serde_json::json!({
            "apa": r.apa, "mengapa": r.mengapa, "bukti": r.bukti, "risiko": r.risiko, "verifikasi": r.verifikasi,
        })).collect::<Vec<_>>(),
        "kpi_operasional": {
            "mtta": crate::web::fmt_dur(k.mtta_secs),
            "mttr": crate::web::fmt_dur(k.mttr_secs),
            "mtbf": crate::web::fmt_dur(k.mtbf_secs),
            "alert_per_insiden": k.noise_per_incident.map(|v| format!("{v:.1}")).unwrap_or_else(|| "—".into()),
            "sumber_alert_teratas": top,
        },
    }))
}

/// Laporan HTML yang berdiri sendiri (dapat dibuka di browser tanpa aplikasi).
pub fn incident_html(conn: &Connection, id: i64) -> Result<String, String> {
    let v = incident_json(conn, id)?;
    let esc = crate::web::esc;
    let list = |key: &str| -> String {
        v[key]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|x| {
                        if x.is_string() {
                            format!("<li>{}</li>", esc(x.as_str().unwrap_or("")))
                        } else {
                            format!("<li>{}</li>", esc(&x.to_string()))
                        }
                    })
                    .collect::<String>()
            })
            .unwrap_or_default()
    };
    let timeline: String = v["timeline"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| {
                    format!(
                        "<tr><td>{}</td><td>{}</td><td>{}</td><td><small>{}</small></td></tr>",
                        esc(x["waktu"].as_str().unwrap_or("")),
                        esc(x["jenis"].as_str().unwrap_or("")),
                        esc(x["ringkasan"].as_str().unwrap_or("")),
                        esc(&x["bukti"].to_string()),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let rca = if v["analisis_rca"].is_null() {
        "<h3>Analisis RCA</h3><p>belum tersedia</p>".to_string()
    } else {
        let a = &v["analisis_rca"];
        format!(
            "<h3>Analisis RCA (model: {})</h3><p><b>Ringkasan masalah:</b> {}</p><ul>{}</ul><ul>{}</ul><ul>{}</ul>",
            esc(a["model"].as_str().unwrap_or("-")),
            esc(a["hasil"]["ringkasan"].as_str().unwrap_or("-")),
            list_at(&a["hasil"]["fakta"], "Fakta"),
            list_at(&a["hasil"]["kemungkinan_penyebab"], "Kemungkinan penyebab"),
            list_at(&a["hasil"]["langkah_pemeriksaan"], "Langkah pemeriksaan"),
        )
    };
    let kp = &v["kpi_operasional"];
    let top_html: String = kp["sumber_alert_teratas"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|x| {
                    format!(
                        "<li>{} — {}</li>",
                        esc(x["alertname"].as_str().unwrap_or("")),
                        esc(&x["jumlah"].to_string())
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    let kpi_html = format!(
        "<h2>KPI Operasional (konteks keseluruhan)</h2><table><tr><th>MTTA</th><th>MTTR</th><th>MTBF</th><th>Alert / insiden</th></tr><tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr></table>{}",
        esc(kp["mtta"].as_str().unwrap_or("—")),
        esc(kp["mttr"].as_str().unwrap_or("—")),
        esc(kp["mtbf"].as_str().unwrap_or("—")),
        esc(kp["alert_per_insiden"].as_str().unwrap_or("—")),
        if top_html.is_empty() {
            String::new()
        } else {
            format!("<p><b>Sumber alert teratas:</b></p><ul>{top_html}</ul>")
        },
    );
    Ok(format!(
        r#"<!doctype html><html lang="id"><head><meta charset="utf-8"><title>Laporan Insiden #{id}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#222}}
table{{border-collapse:collapse;width:100%}}td,th{{border:1px solid #ccc;padding:.4rem;text-align:left;vertical-align:top}}</style></head>
<body><h1>Laporan Insiden #{id}: {}</h1>
<p><b>Status:</b> {} | <b>Severity:</b> {} | <b>Mulai:</b> {} | <b>Selesai:</b> {}</p>
<h2>Ringkasan masalah</h2><p>{}</p>
<h2>Bukti teknis</h2><ul>{}</ul>
<h2>Timeline</h2><table><tr><th>Waktu</th><th>Jenis</th><th>Ringkasan</th><th>Referensi</th></tr>{}</table>
{}
<h2>Catatan penyelesaian</h2><p>{}</p>
<h2>Rekomendasi</h2><ul>{}</ul>
{}
</body></html>"#,
        esc(v["judul"].as_str().unwrap_or("")),
        esc(v["status"].as_str().unwrap_or("")),
        esc(v["severity"].as_str().unwrap_or("")),
        esc(v["waktu_mulai"].as_str().unwrap_or("")),
        esc(v["waktu_selesai"].as_str().unwrap_or("")),
        esc(v["ringkasan_masalah"].as_str().unwrap_or("")),
        list("bukti_teknis"),
        timeline,
        rca,
        esc(v["catatan_penyelesaian"].as_str().unwrap_or("")),
        list("rekomendasi"),
        kpi_html,
    ))
}

fn list_at(v: &serde_json::Value, _label: &str) -> String {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|x| format!("<li>{}</li>", crate::web::esc(&x.to_string())))
                .collect()
        })
        .unwrap_or_default()
}
