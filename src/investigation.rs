use rusqlite::Connection;

pub struct Section {
    pub question: String,
    pub answer: String,
    pub known: bool,
}

pub struct Rec {
    pub apa: String,
    pub mengapa: String,
    pub bukti: String,
    pub risiko: String,
    pub verifikasi: String,
}

/// Alur investigasi terpandu enam pertanyaan (PRD §4.4) + rekomendasi terstruktur (§4.7).
pub fn guided(conn: &Connection, incident_id: i64) -> (Vec<Section>, Vec<Rec>) {
    let inc = match crate::incidents::get(conn, incident_id) {
        Some(i) => i,
        None => return (Vec::new(), Vec::new()),
    };
    let events = crate::incidents::events(conn, incident_id);
    let analysis = crate::incidents::latest_analysis(conn, incident_id);

    // host/layanan terdampak dari alert yang terhubung insiden lewat grup
    let hosts: Vec<String> = conn
        .prepare(
            "SELECT DISTINCT a.labels_json FROM alerts a JOIN alert_groups g ON a.group_id=g.id WHERE g.incident_id=?1",
        )
        .and_then(|mut s| {
            s.query_map([incident_id], |row| row.get::<_, String>(0))
                .map(|it| {
                    it.flatten()
                        .filter_map(|j| serde_json::from_str::<serde_json::Value>(&j).ok())
                        .filter_map(|v| {
                            ["host", "instance", "pod", "service"]
                                .iter()
                                .find_map(|k| v[*k].as_str().map(|s| s.to_string()))
                        })
                        .collect::<Vec<_>>()
                })
        })
        .unwrap_or_default();
    let hosts: Vec<String> = {
        let mut h = hosts;
        h.sort();
        h.dedup();
        h
    };

    let alert_names: Vec<String> = events
        .iter()
        .filter(|e| e.kind == "alert")
        .map(|e| e.summary.clone())
        .collect();

    let sec = vec![
        Section {
            question: "Apa yang terjadi?".into(),
            answer: format!(
                "Insiden \"{}\" dengan severity {} (status {}).",
                inc.title, inc.severity, inc.status
            ),
            known: true,
        },
        Section {
            question: "Sistem atau server mana yang terdampak?".into(),
            answer: if hosts.is_empty() {
                "Belum diketahui — belum ada alert yang terhubung ke insiden ini. Periksa daftar alert dan target Prometheus.".into()
            } else {
                hosts.join(", ")
            },
            known: !hosts.is_empty(),
        },
        Section {
            question: "Kapan masalah mulai muncul?".into(),
            answer: match inc.started_at {
                Some(t) => crate::web::fmt_ts(t),
                None => "Belum diketahui — waktu mulai belum tercatat.".into(),
            },
            known: inc.started_at.is_some(),
        },
        Section {
            question: "Apa indikator yang berubah?".into(),
            answer: if alert_names.is_empty() {
                "Belum diketahui — belum ada indikator (alert/metrik) yang tercatat pada insiden ini.".into()
            } else {
                alert_names.join("; ")
            },
            known: !alert_names.is_empty(),
        },
        Section {
            question: "Apa kemungkinan penyebabnya?".into(),
            answer: match &analysis {
                Some((_, result, _)) => {
                    let causes = result["kemungkinan_penyebab"]
                        .as_array()
                        .map(|a| {
                            a.iter()
                                .map(|c| {
                                    format!(
                                        "{} ({})",
                                        c["penyebab"].as_str().unwrap_or("-"),
                                        c["label"].as_str().unwrap_or("dugaan")
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("; ")
                        })
                        .unwrap_or_default();
                    if causes.is_empty() {
                        "Analisis RCA tidak menemukan kemungkinan penyebab yang dapat dibuktikan.".into()
                    } else {
                        causes
                    }
                }
                None => "Belum diketahui — jalankan analisis RCA atau periksa bukti metrik/log secara manual.".into(),
            },
            known: analysis.is_some(),
        },
        Section {
            question: "Apa tindakan yang disarankan?".into(),
            answer: "Lihat daftar rekomendasi di bawah (dilakukan manual oleh operator).".into(),
            known: true,
        },
    ];

    (sec, recommendations(conn, incident_id))
}

/// Rekomendasi berbasis aturan sederhana (bukan AI) + langkah pemeriksaan hasil analisis.
pub fn recommendations(conn: &Connection, incident_id: i64) -> Vec<Rec> {
    let mut recs = Vec::new();

    let unacked: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM alerts a JOIN alert_groups g ON a.group_id=g.id
             WHERE g.incident_id=?1 AND a.status='firing' AND a.severity='critical' AND a.acknowledged_at IS NULL",
            [incident_id],
            |r| r.get(0),
        )
        .unwrap_or(0);
    if unacked > 0 {
        recs.push(Rec {
            apa: format!("Acknowledge dan periksa {unacked} alert kritis yang belum ditangani"),
            mengapa: "Alert kritis yang belum di-acknowledge berisiko terlewat saat penanganan insiden.".into(),
            bukti: "Daftar alert insiden ini (severity critical, belum di-acknowledge).".into(),
            risiko: "Rendah — acknowledge hanya menandai status, tidak mengubah infrastruktur.".into(),
            verifikasi: "Status alert berubah menjadi sudah ditangani dan tercatat di audit trail.".into(),
        });
    }

    let has_analysis = crate::incidents::latest_analysis(conn, incident_id).is_some();
    if !has_analysis {
        let ai_configured = !crate::db::setting(conn, "ai_base_url", "").is_empty();
        if ai_configured {
            recs.push(Rec {
                apa: "Jalankan analisis RCA".into(),
                mengapa: "Analisis RCA merangkum bukti dan mengajukan kemungkinan penyebab berbukti untuk mempercepat investigasi.".into(),
                bukti: "Belum ada analisis untuk insiden ini.".into(),
                risiko: "Rendah — analisis bersifat read-only dan on-demand.".into(),
                verifikasi: "Hasil analisis tampil dengan bagian ringkasan, fakta, dan kemungkinan penyebab.".into(),
            });
        } else {
            recs.push(Rec {
                apa: "Periksa bukti metrik dan log secara manual di Prometheus/Loki".into(),
                mengapa: "Layanan AI lokal belum dikonfigurasi, jadi penyebab harus diperiksa manual dari bukti yang tersedia.".into(),
                bukti: "Alert dan timeline insiden ini.".into(),
                risiko: "Rendah — pemeriksaan read-only.".into(),
                verifikasi: "Temuan dicatat sebagai catatan insiden.".into(),
            });
        }
    }

    if let Some((_, result, _)) = crate::incidents::latest_analysis(conn, incident_id) {
        if let Some(steps) = result["langkah_pemeriksaan"].as_array() {
            for s in steps.iter().take(5) {
                if let Some(text) = s.as_str() {
                    recs.push(Rec {
                        apa: text.to_string(),
                        mengapa: "Bagian dari langkah pemeriksaan hasil analisis RCA.".into(),
                        bukti: "Hasil analisis RCA insiden ini.".into(),
                        risiko: "Rendah — langkah pemeriksaan bersifat read-only.".into(),
                        verifikasi: "Hasil pemeriksaan dicatat sebagai catatan insiden.".into(),
                    });
                }
            }
        }
    }
    recs
}
