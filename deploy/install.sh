#!/bin/sh
# Pemasang Sigap untuk Linux (systemd).
# Jalankan dari root repo: sudo sh deploy/install.sh target/release/sigapd
set -eu

BIN="${1:-}"
if [ -z "$BIN" ] || [ ! -f "$BIN" ]; then
    echo "pemakaian: sudo sh deploy/install.sh <path-ke-binary-sigapd>" >&2
    exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "jalankan sebagai root" >&2
    exit 1
fi

install -d -m 0755 /usr/local/bin /etc/sigap /var/lib/sigap
install -m 0755 "$BIN" /usr/local/bin/sigapd
install -m 0644 deploy/sigap.service /etc/systemd/system/sigap.service

if [ ! -f /etc/sigap/config.toml ]; then
    install -m 0600 config/sigap.example.toml /etc/sigap/config.toml
    echo "config dibuat: /etc/sigap/config.toml (WAJIB diedit)"
fi

if [ ! -f /etc/sigap/sigap.env ]; then
    (umask 077; printf 'SIGAP_TG_TOKEN=\n' > /etc/sigap/sigap.env)
    chmod 600 /etc/sigap/sigap.env
    echo "env dibuat: /etc/sigap/sigap.env (isikan token BotFather)"
fi

chown root:root /var/lib/sigap
chmod 0700 /var/lib/sigap

systemctl daemon-reload
systemctl enable sigap.service

if grep -q '^SIGAP_TG_TOKEN=$' /etc/sigap/sigap.env; then
    echo
    echo "Token Telegram belum diisi. Service belum dijalankan."
    echo "  1. edit /etc/sigap/config.toml (allowed_user_ids, allowed_chat_ids, never_ban)"
    echo "  2. isi /etc/sigap/sigap.env"
    echo "  3. jalankan: systemctl start sigap"
    echo "  4. lihat log: journalctl -u sigap -f"
else
    systemctl restart sigap.service
    systemctl --no-pager status sigap.service || true
fi
