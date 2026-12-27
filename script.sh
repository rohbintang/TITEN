#!/usr/bin/env bash
# Installer TITEN untuk Linux (Debian/Ubuntu/RHEL dan turunannya).
# Cara pakai:  bash script.sh --help
set -euo pipefail

REPO_URL="${TITEN_REPO:-https://github.com/rohbintang/TITEN.git}"
PORT="${TITEN_PORT:-8800}"

usage() {
  cat <<'EOF'
Installer TITEN — platform AIOps ringan untuk Linux.

Cara pakai:
  bash script.sh           instal TITEN (build + layanan systemd) dari direktori ini
  bash script.sh --help    tampilkan bantuan ini

Variabel lingkungan opsional:
  TITEN_DATA   direktori data (default: /var/lib/titen bila root, ~/.titen selain itu)
  TITEN_REPO   URL git bila script dijalankan di luar repo TITEN
  TITEN_PORT   port web (default: 8800)

Yang dilakukan:
  1. Memeriksa curl dan git
  2. Memasang Rust (rustup, non-interaktif) bila cargo belum ada
  3. Memakai direktori ini (atau clone repo) lalu build rilis
  4. Membuat direktori data dan unit systemd (auto-restart)
  5. Membuka TITEN di browser untuk setup wizard
EOF
}

case "${1:-}" in
  -h | --help)
    usage
    exit 0
    ;;
  "") ;;
  *)
    echo "Argumen tidak dikenal: $1" >&2
    usage >&2
    exit 1
    ;;
esac

# 1. prasyarat
for cmd in curl git; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Error: '$cmd' belum terpasang. Pasang dulu, misalnya: sudo apt install $cmd" >&2
    exit 1
  fi
done

# 2. Rust toolchain (non-interaktif bila belum ada)
if ! command -v cargo >/dev/null 2>&1; then
  echo "cargo belum ada — memasang rustup (non-interaktif)..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable --profile minimal
  # shellcheck source=/dev/null
  source "$HOME/.cargo/env"
fi

# 3. kode sumber: pakai direktori ini bila memang repo TITEN, selain itu clone
SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ ! -f "$SRC_DIR/Cargo.toml" ]; then
  SRC_DIR="$PWD/titen"
  echo "Script di luar repo — clone $REPO_URL ke $SRC_DIR"
  git clone "$REPO_URL" "$SRC_DIR"
fi
cd "$SRC_DIR"

# 4. build rilis
echo "Membangun TITEN (mode rilis)..."
cargo build --release
BIN="$SRC_DIR/target/release/titen"

# 5. direktori data
if [ "$(id -u)" -eq 0 ]; then
  DATA_DIR="${TITEN_DATA:-/var/lib/titen}"
else
  DATA_DIR="${TITEN_DATA:-$HOME/.titen}"
  echo "Berjalan tanpa hak root — data disimpan di $DATA_DIR"
fi
mkdir -p "$DATA_DIR"
chmod 700 "$DATA_DIR"

# 6. unit systemd
SERVICE_USER="${SUDO_USER:-$(id -un)}"
if [ "$(id -u)" -eq 0 ] && command -v systemctl >/dev/null 2>&1; then
  chown -R "$SERVICE_USER" "$DATA_DIR" 2>/dev/null || true
  cat >/etc/systemd/system/titen.service <<EOF
[Unit]
Description=TITEN — platform AIOps ringan
After=network.target

[Service]
Type=simple
User=$SERVICE_USER
ExecStart=$BIN
Environment=TITEN_DATA=$DATA_DIR
Environment=TITEN_ADDR=0.0.0.0:$PORT
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable --now titen
  echo "Layanan systemd 'titen' aktif (auto-start saat boot, auto-restart saat gagal)."
else
  echo
  echo "systemd/root tidak tersedia — jalankan manual:"
  echo "  TITEN_DATA=$DATA_DIR $BIN"
  echo "Agar jalan otomatis, tulis unit systemd di /etc/systemd/system/titen.service:"
  echo "  [Service]"
  echo "  User=$SERVICE_USER"
  echo "  ExecStart=$BIN"
  echo "  Environment=TITEN_DATA=$DATA_DIR"
  echo "  Restart=always"
  echo "lalu: sudo systemctl daemon-reload && sudo systemctl enable --now titen"
fi

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
[ -n "$IP" ] || IP="localhost"
echo
echo "Selesai! Langkah terakhir:"
echo "  1. Buka browser: http://$IP:$PORT"
echo "  2. Ikuti setup wizard: buat akun admin, hubungkan Prometheus/Loki,"
echo "     lalu salin URL webhook Alertmanager (termasuk token) dari halaman Integrasi."
