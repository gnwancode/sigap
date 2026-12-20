# Sigap

Agen pertahanan host ringan dengan kontrol Telegram. Ditulis dalam Rust,
satu binary, tanpa runtime eksternal.

Status: **Fase 2 (Integrity & Containment)** — brute force, file integrity,
canary, ransomware burst, anomali proses, freeze-first, vault rollback,
replay lab, dan audit chain.

## Ruang lingkup (jujur)

Sigap **bukan antivirus**. Tanpa kernel driver dan signature engine, tidak ada
produk user-mode yang bisa mencegah semua malware. Yang dilakukan Sigap:

| Kemampuan | Status |
| --- | --- |
| Deteksi brute force SSH/PAM dan ban IP | Fase 1, aktif |
| Persetujuan aksi lewat tombol Telegram | Fase 1, aktif |
| File integrity + canary + burst ransomware | Fase 2, aktif |
| Anomali proses, freeze-first, kill | Fase 2, aktif |
| Config vault + rollback satu tombol | Fase 2, aktif |
| Replay lab untuk tuning threshold | Fase 2, aktif |
| Audit chain + anchor Telegram | Fase 2, aktif |
| Deteksi koneksi keluar dan threat feed | Fase 3 |
| Audit hardening terjadwal | Fase 3 |
| Incident timeline, TOTP, policy pack, AI opt-in | Fase 4 |
| Dukungan Windows | Fase 4 |

Target resource: binary di bawah 8 MB, RSS idle di bawah 30 MB, CPU idle
di bawah 2 persen. Pengukuran Fase 2 (FIM + proses aktif): binary 6.4 MB,
RSS 8.2 MB.

## Arsitektur

```
Telegram  ->  bot (teloxide)  ->  approval manager (HMAC, TTL, nonce)
                                        |
detektor  ->  Finding  ->  policy  ->  ActionService  ->  nftables/iptables/ufw
   |  |                     |             |  |  |
auth  FIM/proses      dedup/rate     firewall freeze fileops
                                   vault   audit chain
```

Prinsip inti: **detektor tidak pernah mengeksekusi aksi**. Semua aksi melewati
`ActionService` dengan argumen bertipe (`BanIp(IpAddr)`, `FreezeProcess(pid,
start_time)`, `RestoreFile(path, sha256)`, `WhitelistIp(IpNet)`). Tidak ada
field perintah bebas, sehingga kanal kontrol yang disusupi tidak bisa berubah
menjadi eksekusi kode.

## Keamanan bawaan

- Token Telegram hanya dibaca dari environment variable.
- `allowed_user_ids` dan `allowed_chat_ids` wajib diisi; bot menolak semua
  perintah jika kosong (fail-closed).
- Tombol persetujuan memakai token HMAC 8 byte dengan masa berlaku dan nonce
  sekali pakai. Panjang callback 49 byte, di bawah batas Telegram 64 byte.
- `never_ban` selalu menolak loopback, gateway, IP sesi SSH aktif, dan CIDR
  admin yang dikonfigurasi.
- Whitelist menolak CIDR terlalu luas (minimum /8 IPv4, /16 IPv6).
- Freeze memverifikasi `pid + start_time` sehingga PID yang sudah dipakai ulang
  tidak bisa dibekukan/dibunuh, dan auto-resume setelah batas waktu.
- Aksi file hanya diizinkan di dalam `fim.roots` atau parent `vault_paths`,
  menolak path relatif, traversal, dan path di luar root.
- Restore memvalidasi `sshd_config` dengan `sshd -t` dan `sudoers` dengan
  `visudo -cf`; kegagalan validasi membatalkan perubahan.
- Audit trail ditautkan dengan hash (chain) dan head-nya di-anchor ke Telegram.
- Dry-run aktif secara default.
- Tidak ada shell: firewall dan validator memakai argv bertipe.

Detail lengkap ada di [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md).

## Build

Prasyarat: Rust stable (1.85+). Build Linux:

```sh
cargo build --release -p sigapd
```

Binary: `target/release/sigapd`.

Untuk mesin Windows, gunakan WSL atau cross-compile; target Windows penuh
dijadwalkan pada Fase 4 (build via Visual Studio Build Tools).

## Instalasi di VPS

1. Build binary di mesin Linux (atau salin hasil build).
2. Jalankan pemasang dari root repo:

   ```sh
   sudo sh deploy/install.sh target/release/sigapd
   ```

3. Buat bot lewat BotFather, lalu isi token:

   ```sh
   sudoedit /etc/sigap/sigap.env
   # SIGAP_TG_TOKEN=123456:ABC...
   sudo chmod 600 /etc/sigap/sigap.env
   ```

4. Edit `/etc/sigap/config.toml`:
   - `allowed_user_ids` dan `allowed_chat_ids`: kirim `/id` ke bot untuk
     mendapatkan nilainya. Untuk private chat, keduanya sama.
   - `never_ban`: IP rumah, VPN, atau kantor.
   - Biarkan `dry_run = true`.
   - Fase 2: set `fim.enabled = true` dan `fim.roots`, lalu
     `process.enabled = true` setelah yakin dengan threshold.
5. Jalankan:

   ```sh
   sudo systemctl start sigap
   sudo journalctl -u sigap -f
   ```

6. Kirim `/status` ke bot. Ambil baseline FIM dengan `/baseline`, lalu
   setelah 24 jam observasi dan yakin tidak ada false positive, matikan
   dry-run dengan `/dryrun off`.

## Perintah Telegram

| Perintah | Fungsi |
| --- | --- |
| `/status` | Uptime, mode, backend firewall, temuan 24 jam, jumlah ban |
| `/alerts [n]` | Temuan terbaru |
| `/ban <ip> [detik]` | Blokir manual |
| `/unban <ip>` | Buka blokir |
| `/bans` | Daftar blokir aktif |
| `/allow <ip\|cidr> [catatan]` | Tambah whitelist |
| `/pending` | Aksi menunggu persetujuan |
| `/mode [alert_only\|confirm\|tiered\|auto]` | Ubah mode respons |
| `/dryrun [on\|off]` | Ubah simulasi |
| `/pause`, `/resume` | Hentikan atau lanjutkan aksi destruktif |
| `/audit [n]` | Audit trail |
| `/verify` | Verifikasi rantai audit |
| `/fim [status\|rescan]` | Status atau rescan file integrity |
| `/baseline` | Ambil baseline FIM baru |
| `/canary` | Buat file umpan |
| `/procs [n]` | Proses teratas berdasarkan RSS |
| `/freeze <pid>` | Bekukan proses (SIGSTOP, reversible) |
| `/thaw <pid>` | Lanjutkan proses yang dibekukan |
| `/kill <pid>` | Hentikan proses |
| `/vault [n]` | Isi vault |
| `/restore <path> [sha]` | Pulihkan file dari vault |
| `/replay [hari] [ambang] [jendela]` | Simulasi data auth historis |
| `/whatif max_failures=8 window=120 days=7` | Uji threshold kandidat |
| `/fw` | Backend firewall dan status |
| `/id` | Tampilkan user id dan chat id |
| `/help` | Bantuan |

Setiap alert menyertakan tombol persetujuan (HMAC, sekali pakai):

- Ban IP: `Blokir <ip>`, `Tolak`, `Whitelist IP`.
- Proses: `Bekukan proses`, `Tolak`.
- File: `Pulihkan`, `Terima baseline`, `Karantina`.

Freeze adalah aksi utama untuk proses mencurigakan: proses dihentikan sementara
(SIGSTOP), snapshot forensik disimpan ke vault, lalu operator memilih kill,
thaw, atau karantina binary. Proses otomatis dilanjutkan setelah
`process.auto_resume_secs` jika tidak ada keputusan.

## Konfigurasi

Contoh lengkap: [config/sigap.example.toml](config/sigap.example.toml).

Nilai default penting:

```toml
[responder]
mode = "confirm"
dry_run = true
approval_ttl_secs = 600

[auth]
max_failures = 5
window_secs = 60
escalation_secs = [3600, 21600, 86400]
event_retention_days = 30

[fim]
enabled = true
roots = ["/etc", "/root/.ssh", "/var/www"]
burst_files = 200
burst_window_secs = 60
vault_paths = ["/etc/ssh/sshd_config", "/etc/sudoers"]
vault_keep_versions = 5

[process]
enabled = true
interval_secs = 10
cpu_threshold = 85
cpu_samples = 3
auto_freeze = false
auto_resume_secs = 600

[audit]
anchor_interval_hours = 24
```

Escalation berarti ban pertama 1 jam, kedua 6 jam, ketiga dan seterusnya
24 jam. `/unban` tidak mereset hitungan; hapus entri `ban_counts` di database
jika ingin mengulang dari awal.

Catatan FIM:
- `fim.enabled = true` memasang inotify pada `fim.roots`. Pastikan
  `fs.inotify.max_user_watches` cukup untuk jumlah file.
- `auto_baseline = true` hanya mengambil baseline saat database masih kosong.
- File yang berubah **tidak** otomatis diterima; gunakan tombol
  `Terima baseline` atau `/baseline` untuk menerima keadaan baru.
- `vault_paths` menyalin config ke vault setiap baseline; rahasia seperti
  `id_rsa` dan `*.key` sebaiknya tidak dimasukkan.

## Pengujian

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

Cakupan test mencakup parser auth.log, deteksi ambang batas, dedup, guard
never-ban, whitelist terlalu luas, tanda tangan HMAC, replay nonce, expiry,
dry-run, FIM baseline/change/missing, canary, trap port, freeze/resume/kill
proses nyata, quarantine/restore vault, replay lab, audit chain tamper,
backfill rantai, dan alur persetujuan end-to-end.

## Struktur repo

```
crates/
  sigap-core/    domain, config, policy, approval
  sigap-store/   redb: findings, actions, audit chain, bans, vault, canary
  sigap-detect/  auth parser, process anomalies, replay simulator
  sigap-fim/     watcher, baseline, canary, burst, trap ports
  sigap-act/     firewall, freeze/kill, file quarantine/restore
  sigap-bot/     teloxide handlers + notifier
  sigapd/        wiring daemon + CLI
config/          contoh konfigurasi
deploy/          systemd unit, installer, Dockerfile
docs/            threat model dan runbook
```

## Roadmap

- Fase 3: connection table + feed bertanda tangan, adaptive baseline, hardening
  audit, blast-radius preview, digest harian.
- Fase 4: incident timeline + signed export, TOTP, vacation/dead-man switch,
  policy packs, AI explainer opt-in, self-integrity, Windows subset.
