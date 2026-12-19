# Handoff: keadaan terakhir proyek

Ringkasan untuk siapa pun (orang atau sesi Claude baru) yang melanjutkan pekerjaan
ini. Diperbarui 20 Des 2026. Semua perubahan di bawah **belum diuji di perangkat
nyata**; hanya build dan tes unit di GitHub Actions yang sudah hijau.

## Sudah ter-merge ke `main`

- Gelembung chat tidak lagi menyempit ke lebar jam (`wrapLp()` di `bubbleView`).
- Lag kirim: pesan langsung tampil seketika dengan "…", lalu ✓ (atau ✓✓).
- Putaran koneksi Bluetooth dibangunkan saat ada pesan baru; jeda 4 detik selama dua
  menit setelah aktivitas, 15 detik saat idle.
- Pengumuman identitas (PUB, PUB2, PUB3, CAP) ditandatangani sekali dan dipakai ulang.
- Batas 40 koneksi masuk per menit per alamat HP.
- Batas percobaan dekripsi untuk paket baru: burst 128, lalu 4 per detik.
- Memori duplikat paket bertahan setelah aplikasi ditutup (hash dan jam saja).
- Relay tidak meneruskan TTL lebih dari 6.
- Padding 256 / 512 / 2048 / 4096 / 8192 / 9216 byte.
- Tanda diterima (✓✓) dengan saklar di menu; hanya dikirim ke kontak yang
  mengumumkan kemampuan `ack`.
- Dokumen: `docs/security.md` sudah mengikuti kode.

## Menunggu

- Branch `feat/forward-secrecy`: kunci harian hibrida (EC P-256 + ML-KEM-768/1024),
  aktif secara bawaan, dengan saklar di menu. Build dan tes hijau. Belum ada PR, dan
  belum dicoba di HP. Lihat bagian "Forward secrecy" di `docs/security.md`.

## Berikutnya

1. Buka PR `feat/forward-secrecy`, merge, bangun APK, pasang di dua HP, lalu uji:
   kirim pesan bolak-balik, tutup dan buka aplikasi, kirim lagi, ganti hari.
2. Perbarui gambar keamanan (JPG) setelah itu terbukti jalan.
3. Penataan tampilan: pemilih tujuan tidak menunjukkan nama, ruang kosong di atas chat,
   lebar minimum gelembung kecil. Perlu foto dari versi terbaru.
4. Opsional: forward secrecy per pesan lewat prekey sekali pakai; lihat
   `docs/forward-secrecy-design.md` (ada keputusan soal penanda penerima).

## Tidak bisa diperbaiki lewat kode

RFCOMM yang tidak aman sendiri, jitter yang tidak menyembunyikan pertukaran data, TTL
yang bisa diturunkan relay, HP yang kena malware atau di-root, dan kontak yang belum
diverifikasi (cocokkan sidik jari langsung).

## Aturan kerja

- Jangan mengubah algoritma, jitter, atau format paket tanpa alasan kuat.
- Kerjakan di branch baru; jangan menulis langsung ke `main`.
- Setiap perubahan dicek lewat GitHub Actions. Tes unit tidak memakai Android; kelas
  `android.util.Base64` diganti salinan khusus tes di `app/src/test/java/android/util`.
- Kripto yang belum teruji di HP sebaiknya bisa dimatikan lewat menu.
