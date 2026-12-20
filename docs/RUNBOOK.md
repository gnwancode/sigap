# Runbook — Sigap

Panduan operasional untuk Fase 1. Semua perintah diasumsikan dijalankan di VPS
Linux dengan systemd, sebagai root kecuali disebutkan lain.

## 1. Prasyarat

- Distribusi dengan systemd (Ubuntu 22.04+, Debian 12+, RHEL 9+).
- Salah satu backend: nftables (disarankan), iptables, atau ufw.
- Waktu sistem sinkron (chrony/systemd-timesyncd). Token persetujuan memakai
  jam sistem.
- Bot Telegram dari BotFather.
- Rust hanya diperlukan untuk build, bukan di server.

## 2. Instalasi

```sh
# di mesin build
cargo build --release -p sigapd

# salin target/release/sigapd ke server, lalu dari root repo di server:
sudo sh deploy/install.sh target/release/sigapd
```

Isi konfigurasi:

```sh
sudoedit /etc/sigap/config.toml
sudoedit /etc/sigap/sigap.env      # SIGAP_TG_TOKEN=...
sudo chmod 600 /etc/sigap/sigap.env
```

Nilai minimum yang wajib diisi:

- `telegram.allowed_user_ids`
- `telegram.allowed_chat_ids`
- `responder.never_ban` (CIDR admin/VPN)

Validasi tanpa menjalankan:

```sh
sudo -u root SIGAP_TG_TOKEN=dummy /usr/local/bin/sigapd \
  --config /etc/sigap/config.toml --check
```

`--check` hanya memvalidasi TOML dan aturan; token tidak dipanggil.

Mulai layanan:

```sh
sudo systemctl start sigap
sudo systemctl status sigap
sudo journalctl -u sigap -f
```

## 3. Verifikasi awal

1. Kirim `/id` ke bot, pastikan user id dan chat id cocok dengan config.
2. Kirim `/status`. Periksa mode, dry-run, dan backend firewall.
3. Kirim `/fw`. Jika backend `null`, tidak ada nft/iptables/ufw yang terdeteksi.
4. Kirim `/alerts`. Seharusnya kosong pada instalasi baru.

### 3.1 Mengaktifkan Fase 2

Edit `/etc/sigap/config.toml`:

```toml
[fim]
enabled = true
roots = ["/etc", "/root/.ssh", "/var/www"]
auto_baseline = true
canary_dirs = ["/var/www/html/uploads"]

[process]
enabled = true
interval_secs = 10
```

Restart, lalu:

1. `/fim status` — pastikan baseline dan canary terisi.
2. `/baseline` — ambil baseline baru jika perlu.
3. `/procs` — pastikan daftar proses wajar.
4. `/verify` — rantai audit harus "utuh".

### 3.2 Uji FIM dan canary

Gunakan folder uji, bukan config produksi:

```sh
sudo mkdir -p /var/www/sigap-test
echo one | sudo tee /var/www/sigap-test/app.conf
```

Ubah file, lalu tunggu alert. Tombol yang muncul: Pulihkan, Terima baseline,
Karantina. Sentuh file `sigap-canary-*` di folder canary untuk memicu alert
Critical.

Uji burst (hati-hati, lakukan di folder uji):

```sh
for i in $(seq 1 250); do echo "x$i" | sudo tee /var/www/sigap-test/f$i >/dev/null; done
```

Yang diharapkan: satu alert Critical "ledakan perubahan file", bukan 250 alert.

### 3.3 Uji proses dan freeze

```sh
cp /bin/sleep /tmp/sigap-test
/tmp/sigap-test 300 &
```

Tunggu satu interval proses. Alert "Proses berjalan dari direktori sementara"
muncul. Lalu:

- `/freeze <pid>` — proses berhenti (state T), snapshot masuk vault.
- `/thaw <pid>` — proses berjalan lagi.
- `/kill <pid>` — proses dihentikan permanen.

Jika tidak ada keputusan, proses otomatis dilanjutkan setelah
`process.auto_resume_secs`. Verifikasi dengan `ps -o stat= -p <pid>`.

### 3.4 Vault dan restore

- `/vault` menampilkan objek tersimpan.
- Setelah file di `vault_paths` berubah, alert menawarkan Restore.
- Restore memvalidasi `sshd_config` dengan `sshd -t` dan `sudoers` dengan
  `visudo -cf`; jika validasi gagal, perubahan dibatalkan.
- Uji pertama pada file non-kritis. Pastikan path berada di dalam
  `fim.roots` atau parent `vault_paths`.

### 3.5 Replay dan audit

Setelah beberapa hari data terkumpul:

```text
/replay 7
/whatif max_failures=8 window=120 days=7
/verify
```

Replay tidak mengubah data dan tidak membuat aksi. Gunakan hasilnya untuk
menentukan threshold sebelum `/dryrun off`. Anchor audit dikirim ke chat
setiap `audit.anchor_interval_hours`.

### 3.6 Troubleshooting Fase 2

| Gejala | Periksa |
| --- | --- |
| FIM tidak mendeteksi perubahan | root benar, `fim.enabled`, batas `max_file_size_mb`, exclude |
| `No space left on device` saat watch | naikkan `fs.inotify.max_user_watches` |
| Freeze ditolak | PID terlindungi, atau `start_time` sudah berubah |
| Restore ditolak | path di luar root, tidak ada versi vault, atau validator tidak ada |
| Proses wajar dianggap mencurigakan | tambahkan ke `process.allow_comms` / `allow_paths` |
| Terlalu banyak alert FIM | perbaiki `exclude`, ambil baseline baru, atau naikkan debounce |

## 4. Uji deteksi tanpa menyerang siapa pun

Gunakan alamat TEST-NET-3 `203.0.113.9` dan log terpisah agar auth.log asli
tidak tercemar.

```sh
sudo install -m 0600 /dev/null /var/log/sigap-test.log
sudoedit /etc/sigap/config.toml
```

Sementara ubah:

```toml
[auth]
source = "file"
log_paths = ["/var/log/sigap-test.log"]
from_start = true
```

Restart, lalu suntikkan enam baris:

```sh
for i in 1 2 3 4 5 6; do
  echo "Nov  1 01:02:0$i host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2" \
    | sudo tee -a /var/log/sigap-test.log >/dev/null
done
```

Yang diharapkan:

- Satu alert di Telegram dengan tombol Blokir, Tolak, Whitelist.
- Karena dry-run aktif, menyetujui tombol menghasilkan status simulasi.
- `/bans` menampilkan entri bertanda simulasi.
- `/audit` mencatat aksi.

Kembalikan config (`source = "auto"`, log_paths semula, `from_start = false`),
lalu `systemctl restart sigap`.

## 5. Go-live

1. Biarkan dry-run aktif minimal 24 jam pada trafik nyata.
2. Periksa `/alerts` setiap hari; cari pola false positive.
3. Jika aman, kirim `/dryrun off`.
4. Uji satu ban manual dari IP TEST-NET (`/ban 203.0.113.9 60`) dan pastikan
   `/bans` menampilkan backend nyata, lalu `/unban 203.0.113.9`.
5. Pastikan IP admin masih bisa masuk.

## 6. Operasi harian

| Kebutuhan | Perintah |
| --- | --- |
| Ringkasan | `/status` |
| Temuan terbaru | `/alerts 10` |
| Blokir aktif | `/bans` |
| Audit | `/audit 20` |
| Integritas rantai | `/verify` |
| Status FIM | `/fim status`, `/fim rescan` |
| Proses | `/procs 15` |
| Vault | `/vault 10` |
| Jeda aksi | `/pause`, lalu `/resume` |
| Tambah admin | `/allow 198.51.100.7 kantor` |

## 7. Keadaan darurat

**Bot memblokir akses sendiri**

```sh
sudo systemctl stop sigap
sudo nft delete table inet sigap        # jika backend nftables
# atau
sudo iptables -F SIGAP                  # jika backend iptables
# atau
sudo ufw status numbered                # hapus aturan terkait
```

Lalu perbaiki `never_ban`, jalankan ulang.

**Bot tidak merespons**

```sh
sudo systemctl status sigap
sudo journalctl -u sigap -n 100 --no-pager
```

Penyebab umum: token salah, user/chat id tidak cocok, jaringan ke Telegram
terblokir, atau config tidak valid.

**Layanan macet karena proses dibekukan**

```text
/thaw <pid>
```

atau dari shell:

```sh
kill -CONT <pid>
```

Proses juga otomatis dilanjutkan setelah `process.auto_resume_secs`.

**Aksi gagal dengan pesan izin**

Backend firewall butuh root atau capability NET_ADMIN. Pastikan unit systemd
tidak diubah dan binary dijalankan oleh systemd, bukan manual sebagai user
biasa.

## 8. Rotasi rahasia

**Token Telegram**

1. BotFather -> `/revoke` -> pilih bot -> token baru.
2. `sudoedit /etc/sigap/sigap.env`.
3. `sudo systemctl restart sigap`.

**Kunci HMAC**

```sh
sudo systemctl stop sigap
sudo rm /var/lib/sigap/hmac.key
sudo systemctl start sigap
```

Semua tombol persetujuan lama otomatis tidak berlaku. Kunci baru dibuat dengan
mode 0600.

## 9. Backup dan restore

Yang perlu dibackup:

- `/etc/sigap/config.toml`
- `/etc/sigap/sigap.env` (rahasia)
- `/var/lib/sigap/sigap.db`
- `/var/lib/sigap/hmac.key`

```sh
sudo systemctl stop sigap
sudo tar -C / -czf /root/sigap-backup.tgz \
  etc/sigap var/lib/sigap
sudo systemctl start sigap
```

Restore: ekstrak ke lokasi semula, pastikan owner root dan mode direktori 0700,
lalu start.

## 10. Upgrade dan rollback

```sh
cargo build --release -p sigapd
sudo install -m 0755 target/release/sigapd /usr/local/bin/sigapd
sudo systemctl restart sigap
```

Rollback: simpan binary lama sebelum menimpa, lalu timpa kembali dan restart.
Format database Fase 1 stabil; migrasi akan didokumentasikan saat berubah.

## 11. Troubleshooting

| Gejala | Periksa |
| --- | --- |
| `another sigap instance is already running` | `pgrep -a sigapd`, hapus lock hanya jika proses benar-benar mati |
| Backend `null` | `command -v nft iptables ufw` |
| Ufw tidak menegakkan aturan | `ufw status` harus aktif |
| Tidak ada event padahal ada brute force | `auth.source`, path log, `journalctl -t sshd` |
| Alert berulang terus | turunkan `dedup_window_secs`, periksa `max_findings_per_minute` |
| Ban tidak berlaku | backend, capability, log `journalctl -u sigap` |
| Bot diam | token, allowlist, koneksi keluar 443 |

## 12. Uninstall

```sh
sudo systemctl disable --now sigap
sudo rm /etc/systemd/system/sigap.service
sudo systemctl daemon-reload
sudo rm -rf /etc/sigap /var/lib/sigap
sudo rm /usr/local/bin/sigapd
```

Bersihkan juga aturan firewall yang dibuat Sigap:

```sh
sudo nft delete table inet sigap
sudo iptables -F SIGAP && sudo iptables -X SIGAP
```
