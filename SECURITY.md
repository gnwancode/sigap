# Security Policy

## Versi yang didukung

Fase 1 (0.1.x). Perbaikan keamanan hanya diberikan untuk versi terbaru di
branch utama.

## Melaporkan kerentanan

Jangan membuka issue publik untuk masalah keamanan. Gunakan private security
advisory pada repositori GitHub proyek ini. Jika kanal tersebut tidak tersedia,
hubungi pemelihara secara langsung dan sertakan:

- versi dan commit,
- deskripsi dampak,
- langkah reproduksi minimal,
- saran mitigasi jika ada.

Kami akan mengonfirmasi penerimaan dan memberikan perkiraan waktu perbaikan.
Mohon beri waktu sebelum publikasi.

## Ruang lingkup

Dalam cakupan:

- Bypass otorisasi bot (user/chat allowlist).
- Pemalsuan atau replay callback persetujuan.
- Bypass `never_ban` atau whitelist.
- Eksekusi perintah sewenang-wenang melalui kanal Telegram.
- Kebocoran token, kunci HMAC, atau isi database.
- Kelemahan pada parser log yang menyebabkan panic atau salah klasifikasi
  berbahaya.

Di luar cakupan:

- Serangan yang membutuhkan akses root ke host.
- Serangan fisik.
- Ketersediaan layanan Telegram.
- Kerentanan pada `nft`, `iptables`, `ufw`, atau kernel.
- Laporan hasil pemindaian otomatis tanpa bukti dampak.

## Jaminan desain

- Tidak ada eksekusi perintah dari string Telegram.
- Argumen aksi bertipe dan tervalidasi.
- Callback bertanda tangan HMAC, berbatas waktu, dan sekali pakai.
- Allowlist fail-closed.
- Dry-run tidak pernah menyentuh firewall.
- Audit trail untuk setiap aksi.

## Penanganan rahasia

- Token Telegram hanya dari environment variable, tidak pernah ditulis ke
  konfigurasi atau log.
- Kunci HMAC dibuat otomatis dengan mode 0600 dan tidak pernah dicetak.
- Jangan melampirkan `sigap.env`, `hmac.key`, atau `sigap.db` ke laporan.

## Telemetri

Sigap tidak mengirim telemetri. Satu-satunya koneksi keluar pada Fase 1 adalah
Telegram Bot API (dan DNS). Fase 3 akan menambahkan unduhan threat feed secara
opt-in yang dapat dimatikan lewat konfigurasi.
