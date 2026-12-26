use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Key, Nonce,
};
use rusqlite::{params, Connection};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub role: String,
}

pub fn rand_bytes(n: usize) -> Vec<u8> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    let mut f = std::fs::File::open("/dev/urandom").expect("buka /dev/urandom");
    f.read_exact(&mut buf).expect("baca /dev/urandom");
    buf
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("data terenkripsi tidak valid".into());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "data terenkripsi tidak valid".to_string())
        })
        .collect()
}

fn key_path(data_dir: &Path) -> std::path::PathBuf {
    data_dir.join("key.bin")
}

pub fn ensure_key(data_dir: &Path) -> std::io::Result<()> {
    let p = key_path(data_dir);
    if !p.exists() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)?;
        f.write_all(&rand_bytes(32))?;
    }
    Ok(())
}

fn load_key(data_dir: &Path) -> [u8; 32] {
    let b = std::fs::read(key_path(data_dir)).expect("key file hilang");
    let mut k = [0u8; 32];
    k.copy_from_slice(&b[..32]);
    k
}

pub fn encrypt(data_dir: &Path, plaintext: &str) -> String {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&load_key(data_dir)));
    let mut nonce = rand_bytes(12);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), plaintext.as_bytes())
        .expect("enkripsi gagal");
    nonce.extend_from_slice(&ct);
    hex(&nonce)
}

pub fn decrypt(data_dir: &Path, enc_hex: &str) -> Result<String, String> {
    let raw = unhex(enc_hex)?;
    if raw.len() < 13 {
        return Err("data terenkripsi tidak valid".into());
    }
    let (n, ct) = raw.split_at(12);
    let cipher = ChaCha20Poly1305::new(Key::from_slice(&load_key(data_dir)));
    let pt = cipher
        .decrypt(Nonce::from_slice(n), ct)
        .map_err(|_| "gagal mendekripsi kredensial".to_string())?;
    String::from_utf8(pt).map_err(|_| "kredensial bukan teks valid".to_string())
}

pub fn hash_password(pw: &str) -> String {
    use argon2::password_hash::{rand_core::OsRng, SaltString};
    use argon2::{Argon2, PasswordHasher};
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(pw.as_bytes(), &salt)
        .expect("hash password gagal")
        .to_string()
}

pub fn verify_password(pw: &str, hash: &str) -> bool {
    use argon2::password_hash::PasswordHash;
    use argon2::{Argon2, PasswordVerifier};
    match PasswordHash::new(hash) {
        Ok(h) => Argon2::default().verify_password(pw.as_bytes(), &h).is_ok(),
        Err(_) => false,
    }
}

/// Validasi input di trust boundary: username dan password minimal.
pub fn valid_username(u: &str) -> bool {
    u.len() >= 3
        && u.len() <= 64
        && u
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-')
}

pub fn valid_password(pw: &str) -> bool {
    (8..=256).contains(&pw.len())
}

pub fn create_session(conn: &Connection, user_id: i64) -> String {
    let token = hex(&rand_bytes(32));
    conn.execute(
        "INSERT INTO sessions(token,user_id,created_at) VALUES(?1,?2,?3)",
        params![token, user_id, crate::db::now()],
    )
    .ok();
    token
}

pub fn cookie_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    let cookie = headers.get("cookie")?.to_str().ok()?;
    for pair in cookie.split(';') {
        let mut it = pair.trim().splitn(2, '=');
        let k = it.next()?;
        if k == name {
            return Some(it.next().unwrap_or("").to_string());
        }
    }
    None
}

pub fn current_user(conn: &Connection, headers: &axum::http::HeaderMap) -> Option<User> {
    let token = cookie_value(headers, "titen_session")?;
    conn.query_row(
        "SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=?1",
        [token],
        |r| {
            Ok(User {
                id: r.get(0)?,
                username: r.get(1)?,
                role: r.get(2)?,
            })
        },
    )
    .ok()
}

pub fn session_cookie(token: &str, secure: bool) -> String {
    format!(
        "titen_session={token}; Path=/; HttpOnly; SameSite=Lax{}",
        if secure { "; Secure" } else { "" }
    )
}

pub fn is_secure_request(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.starts_with("https"))
        .unwrap_or(false)
}

pub fn audit(conn: &Connection, user_id: Option<i64>, action: &str, subject: &str) {
    conn.execute(
        "INSERT INTO audit_log(user_id,action,subject,at,meta_json) VALUES(?1,?2,?3,?4,'{}')",
        params![user_id, action, subject, crate::db::now()],
    )
    .ok();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enkripsi_dekripsi_roundtrip() {
        let dir = std::env::temp_dir().join(format!("titen-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        ensure_key(&dir).unwrap();
        let enc = encrypt(&dir, "rahasia:token123");
        assert!(!enc.contains("rahasia"), "ciphertext tidak boleh memuat plaintext");
        assert_eq!(decrypt(&dir, &enc).unwrap(), "rahasia:token123");
        std::fs::remove_dir_all(&dir).ok();
    }
}
