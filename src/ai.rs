use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Rca {
    #[serde(default)]
    pub ringkasan: String,
    #[serde(default)]
    pub fakta: Vec<String>,
    #[serde(default)]
    pub kemungkinan_penyebab: Vec<Cause>,
    #[serde(default)]
    pub bukti_bertentangan: Vec<String>,
    #[serde(default)]
    pub langkah_pemeriksaan: Vec<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Cause {
    #[serde(default)]
    pub penyebab: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub bukti_pendukung: Vec<String>,
    #[serde(default)]
    pub klaim_tanpa_bukti: bool,
}

/// Parse output model ke struktur RCA terstruktur.
pub fn parse_output(text: &str) -> Result<Rca, String> {
    let start = text.find('{').unwrap_or(0);
    let end = text.rfind('}').map(|i| i + 1).unwrap_or(text.len());
    let t = if start < end { &text[start..end] } else { text };
    let mut rca: Rca =
        serde_json::from_str(t).map_err(|e| format!("hasil AI bukan JSON yang valid: {e}"))?;
    for c in &mut rca.kemungkinan_penyebab {
        if c.penyebab.trim().is_empty() {
            continue;
        }
        // spek rca-ai: "terkonfirmasi" hanya bila didukung bukti yang memadai
        if c.bukti_pendukung.is_empty() {
            c.klaim_tanpa_bukti = true;
            c.label = "dugaan".into();
        } else if c.label.trim().to_lowercase() != "terkonfirmasi" {
            c.label = "dugaan".into();
        }
    }
    rca.kemungkinan_penyebab.retain(|c| !c.penyebab.trim().is_empty());
    Ok(rca)
}

fn prompt(context: &str) -> String {
    format!(
        "Anda adalah asisten analisis insiden infrastruktur. Jawab HANYA dengan objek JSON tanpa teks lain, skema:\n\
         {{\"ringkasan\":\"...\",\"fakta\":[\"...\"],\"kemungkinan_penyebab\":[{{\"penyebab\":\"...\",\"label\":\"dugaan\",\"bukti_pendukung\":[\"...\"]}}],\"bukti_bertentangan\":[\"...\"],\"langkah_pemeriksaan\":[\"...\"]}}\n\
         Aturan: setiap kemungkinan penyebab WAJIB memuat bukti_pendukung yang merujuk data di bawah (alert, metrik, log); bila tidak ada bukti, tulis [] dan sistem menandainya klaim tanpa bukti.\n\
         Tulis dalam bahasa Indonesia yang mudah dipahami non-spesialis.\n\n\
         Data insiden:\n{context}"
    )
}

/// Analisis RCA on-demand. `mode`: "lokal" (Ollama `/api/chat`) atau "eksternal"
/// (API OpenAI-compatible `{base}/chat/completions`, autentikasi Bearer).
pub async fn analyze(
    client: &reqwest::Client,
    mode: &str,
    base_url: &str,
    model: &str,
    api_key: Option<&str>,
    context: &str,
) -> Result<Rca, String> {
    let base = base_url.trim_end_matches('/');
    let msg = serde_json::json!({"role": "user", "content": prompt(context)});
    let (url, body) = if mode == "eksternal" {
        (
            format!("{base}/chat/completions"),
            serde_json::json!({"model": model, "messages": [msg]}),
        )
    } else {
        (
            format!("{base}/api/chat"),
            serde_json::json!({"model": model, "stream": false, "format": "json", "messages": [msg]}),
        )
    };
    let mut req = client.post(&url).json(&body);
    if let Some(k) = api_key.filter(|k| !k.is_empty()) {
        req = req.bearer_auth(k);
    }
    let resp = req
        .timeout(std::time::Duration::from_secs(120))
        .send()
        .await
        .map_err(|e| format!("tidak dapat menghubungi layanan AI: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("layanan AI menjawab status {}", resp.status()));
    }
    let v: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("respons layanan AI tidak valid: {e}"))?;
    let content = v["message"]["content"]
        .as_str()
        .or_else(|| v["choices"][0]["message"]["content"].as_str())
        .ok_or("respons layanan AI tidak memuat jawaban")?;
    parse_output(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_json_bersarang_dan_tandai_klaim_tanpa_bukti() {
        let raw = "```json\n{\"ringkasan\":\"CPU tinggi\",\"fakta\":[\"alert HighCPU\"],\"kemungkinan_penyebab\":[
            {\"penyebab\":\"lonjakan trafik\",\"label\":\"dugaan\",\"bukti_pendukung\":[\"metrik requests naik 3x\"]},
            {\"penyebab\":\"bug deployment\",\"label\":\"terkonfirmasi\",\"bukti_pendukung\":[]}
        ],\"bukti_bertentangan\":[],\"langkah_pemeriksaan\":[\"cek log akses\"]}\n```";
        let rca = parse_output(raw).unwrap();
        assert_eq!(rca.ringkasan, "CPU tinggi");
        assert_eq!(rca.kemungkinan_penyebab.len(), 2);
        let (a, b) = (&rca.kemungkinan_penyebab[0], &rca.kemungkinan_penyebab[1]);
        assert_eq!(a.label, "dugaan");
        assert!(!a.klaim_tanpa_bukti);
        assert!(b.klaim_tanpa_bukti, "tanpa bukti wajib ditandai");
        assert_eq!(b.label, "dugaan", "tanpa bukti tidak boleh berlabel terkonfirmasi");
    }

    #[test]
    fn parse_ditolak_bila_bukan_json() {
        assert!(parse_output("maaf, saya tidak bisa").is_err());
    }
}
