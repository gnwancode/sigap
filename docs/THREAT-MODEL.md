# Threat Model — Sigap Fase 1

Dokumen ini menjelaskan aset, batas kepercayaan, ancaman utama, dan mitigasi
yang sudah diterapkan di kode. Diperbarui untuk Fase 1 (auth brute force).

## 1. Aset

| Aset | Dampak jika disalahgunakan |
| --- | --- |
| Host yang dilindungi | Kompromi penuh, data hilang, ransomware |
| Konfigurasi firewall | Self-lockout atau membuka akses |
| Token bot Telegram | Kendali penuh atas agent |
| Kunci HMAC approval | Pemalsuan tombol persetujuan |
| Database audit | Hilangnya bukti, manipulasi riwayat |
| Kredensial SSH host | Akses administratif |

## 2. Batas kepercayaan

1. **Telegram -> bot.** Semua teks, user id, chat id, dan callback data
   dianggap tidak tepercaya. Otorisasi dilakukan sebelum parsing perintah.
2. **Log auth -> parser.** Isi baris log tidak tepercaya; hanya pola yang
   dikenal yang menghasilkan event. Baris mentah disimpan sebagai evidence
   dan di-escape saat ditampilkan.
3. **Detektor -> executor.** Detektor hanya menghasilkan `Finding`. Tidak ada
   jalur dari detektor langsung ke firewall.
4. **Operator -> aksi.** Aksi destruktif memerlukan konfirmasi atau perintah
   eksplisit, dengan pengecualian mode `auto` yang harus dipilih sadar.
5. **Agent -> sistem.** Eksekusi firewall memakai argv bertipe, tanpa shell.

## 3. Ancaman dan mitigasi

| # | Ancaman | Mitigasi di kode | Sisa risiko |
| --- | --- | --- | --- |
| T1 | Penyerang mengirim perintah ke bot | Allowlist user + chat, fail-closed, rate limit 20/menit (`sigap-bot/src/lib.rs`) | Token bocor = kendali penuh |
| T2 | Callback palsu atau replay | HMAC-SHA256 8 byte, expiry 10 menit, nonce sekali pakai atomik (`approval.rs`, `store.consume_approval`) | Kunci HMAC bocor |
| T3 | Self-lockout saat memblokir admin | `never_ban` + loopback + gateway + IP sesi SSH + whitelist (`sigap-act/src/actions.rs`) | Admin berpindah IP tanpa update config |
| T4 | Whitelist terlalu luas mematikan proteksi | Minimum /8 IPv4 dan /16 IPv6 (`GuardError::WhitelistTooBroad`) | Operator tetap bisa membuat /8 |
| T5 | False positive massal | Dedup 10 menit, rate limit global, batas satu aksi pending per IP, dry-run default | Ambang terlalu rendah |
| T6 | Injeksi perintah lewat shell | Tidak ada shell; aksi bertipe; IP divalidasi `IpAddr`; tidak ada field string bebas | Bug di backend eksternal (nft/iptables) |
| T7 | Config diubah lewat chat | Perintah hanya mengubah setting runtime yang diizinkan; config file tidak pernah ditulis dari chat | Root dapat mengedit file |
| T8 | Bot menjadi RCE | `ActionKind` tertutup, tidak ada `exec` generik, tidak ada upload/unduh | Kompromi root host |
| T9 | Replay aksi setelah restart | State aksi dan nonce persisten di redb | Salinan database lama |
| T10 | Log injection | Regex ketat; evidence di-escape; tidak ada evaluasi konten | Beban parsing |
| T11 | Ban menghapus akses SSH aktif | IP sesi SSH ditambahkan otomatis ke `never_ban` | Koneksi lewat proxy |
| T12 | Jam sistem mundur/maju | Expiry memakai jam sistem | Clock skew memperpanjang/mempersingkat TTL |
| T13 | Aksi gagal diam-diam | State `failed` + audit + pesan Telegram | Telegram down |
| T14 | Dua instance berjalan bersamaan | Lock file eksklusif (`fs2`) | Lock hilang manual |
| T15 | Binary dimodifikasi | Belum ada verifikasi tanda tangan | Root host |
| T16 | Banjir event FIM (DoS) | Debounce, exclude, batas ukuran file, agregasi burst, rate limit global | Overflow antrean inotify |
| T17 | Canary dianggap false positive | Nama file jelas, hanya dibuat di `canary_dirs`, alert Critical dengan konteks | Operator mengabaikan alert |
| T18 | Freeze memblokir layanan | Auto-resume, PID terlindungi, snapshot sebelum aksi, tombol thaw | Layanan kritis tetap berhenti sementara |
| T19 | Vault menyimpan rahasia | Direktori 0700, blob 0600, exclude `id_*`/`*.key`, batas ukuran | Config berisi kredensial |
| T20 | Path traversal pada restore/quarantine | Path absolut, tolak `..`, canonicalize, wajib di dalam root yang diizinkan | Race symlink setelah validasi |
| T21 | Restore merusak layanan | Validasi `sshd -t`/`visudo -cf`, tulis atomik, rollback saat validasi gagal | Config lain tanpa validator |
| T22 | Riwayat audit ditulis ulang | Hash chain + anchor head ke Telegram | Bot dapat menghapus pesan anchor |
| T23 | Replay membocorkan data historis | Hanya lewat bot dengan allowlist; data tetap di host | Kompromi akun Telegram |
| T24 | Freeze pada PID yang sudah dipakai ulang | Verifikasi `pid + start_time` sebelum sinyal | Kernel membungkus start_time (sangat lama) |
| T25 | Baseline poisoning | Baseline tidak pernah diterima otomatis; perubahan tetap alert sampai di-ACC | Operator menerima perubahan berbahaya |
| T26 | Port umpan disalahgunakan | Banner-only, tanpa parsing protokol, rate-limited oleh policy | Trafik scan masuk |

## 4. Invarian yang tidak boleh dilanggar

1. Tidak ada eksekusi perintah dari string yang berasal dari Telegram.
2. `never_ban` diperiksa sebelum firewall dipanggil, bukan sesudah.
3. Token persetujuan hanya sah sekali dan hanya untuk satu aksi.
4. `dry_run` tidak pernah memanggil backend firewall.
5. Setiap aksi yang dieksekusi atau ditolak memiliki entri audit.
6. Bot tidak pernah menulis konfigurasi utama.
7. Config yang tidak valid menggagalkan startup, bukan berjalan dengan default.

## 5. Ancaman di luar cakupan Fase 2

- Rootkit atau malware dengan hak root.
- Serangan fisik.
- Eksfiltrasi data melalui enkripsi yang sah.
- Serangan pada penyedia Telegram.
- Serangan rantai pasok crate (mitigasi: lockfile, audit dependensi berkala).
- Packet capture dan analisis payload.
- Ransomware yang menulis langsung ke disk tanpa melewati filesystem yang
  dipantau, atau yang menghapus canary sebelum memicu event.
- Windows (dijadwalkan Fase 4).

## 6. Rekomendasi operasional

- Jalankan dry-run minimal 24 jam sebelum mengaktifkan blokir nyata.
- Ambil baseline FIM saat host dalam keadaan bersih, lalu review setiap
  perubahan sebelum menekan "Terima baseline".
- Simpan `hmac.key`, `sigap.db`, dan direktori `vault/` di direktori 0700 milik
  root, dan pastikan backup mencakup keduanya.
- Periksa `fs.inotify.max_user_watches` sebelum memantau direktori besar.
- Rotasi token BotFather jika pernah terlihat di layar atau log.
- Batasi akses SSH langsung; gunakan VPN atau bastion, dan masukkan CIDR-nya
  ke `never_ban`.
- Pantau `/audit` dan jalankan `/verify` berkala; log ini adalah bukti utama.
