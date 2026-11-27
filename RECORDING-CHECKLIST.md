# Checklist Rekaman — HackerOne #4236955 (R2-MWP-01)

> Untuk Tuan, di HP Android (Itel P55). Baca sampai habis SEBELUM mulai
> merekam. Jangan ada langkah yang dilewati. Kalau ada yang gagal, JANGAN
> diulang diam-diam — catat menitnya, lanjutkan, dan laporkan apa adanya.

## Yang disiapkan dulu (sebelum rekaman)

- [ ] Base app sudah update ke versi terbaru dari Google Play. Catat
      nomor versinya (Play Store > Base > About): ____________
- [ ] Domain dan file sudah deploy dan dicek dengan curl (lihat
      HANDSHAKE-URL.txt): `index.html` di root, dua file `.well-known`
      bisa dibuka, `assetlinks.json` sudah berisi fingerprint yang benar.
- [ ] Base app sudah login dengan wallet Tuan SENDIRI. Jangan pakai wallet
      orang lain, jangan pakai wallet baru yang kosong tanpa dana test.
- [ ] Siapkan dana test: saldo kecil secukupnya di wallet itu. Rekaman
      `personal_sign` tidak memindahkan dana dan tidak kena gas.
      `eth_sendTransaction` (opsional) hanya kirim 0 ETH ke alamat sendiri,
      tapi gas mainnet tetap dibayar — kecil, tapi itu uang sungguhan.
- [ ] HP cukup baterai, cukup ruang penyimpanan untuk video, mode Jangan
      Ganggu (Do Not Disturb) AKTIF supaya tidak ada notifikasi yang
      menutupi layar.
- [ ] Matikan VPN / ad-block yang bisa mengubah halaman.

## Keselamatan — jangan dilanggar

- Wallet Tuan sendiri saja. Dana test saja.
- Jangan klaim appId lain selain contoh `com.uniswap.app` yang diminta
  triager. Jangan pakai appId aplikasi lain yang Tuan kenal.
- Jangan setujui transaksi yang nilainya bukan 0, tujuannya bukan alamat
  Tuan sendiri, atau chain-nya bukan yang Tuan harapkan. Kalau layar
  konfirmasi menunjukkan sesuatu yang lain: TOLAK, hentikan rekaman,
  laporkan.
- Jangan memasukkan seed phrase / private key ke mana pun. Halaman
  starter tidak pernah meminta itu.

## Rekaman (satu video, tanpa jeda, tanpa edit)

1. **Mulai screen recording HP.** Pastikan indikator rekaman terlihat.
   Tunjukkan dulu, sebentar: Play Store > Base, versinya terbaru.
2. **Buka Chrome, kunjungi `https://untunge.github.io/`** (atau domain pengganti
   yang dipakai). Tunggu halaman starter tampil seluruhnya.
3. **Tunjukkan layar halaman starter**: appId `com.uniswap.app`,
   callback `https://untunge.github.io/`, dan URL handshake persis di layar.
   Scroll pelan supaya URL-nya terbaca. Ucapkan (atau biarkan teks di
   layar yang berbicara): ini halaman Tuan sendiri.
4. **Tap “Open in Base app (go.cb-w.com)”.**
   - Kalau Android menampilkan pemilih aplikasi, pilih **Base** dan
     katakan di rekaman aplikasi mana yang dipilih.
   - Kalau yang terbuka bukan Base (misalnya Coinbase Wallet), JANGAN
     lanjutkan di aplikasi itu: kembali, dan pakai tombol fallback
     `wallet.coinbase.com` di halaman starter, lalu catat.
5. **Layar otorisasi Base app** — INI BAGIAN TERPENTING. Diamkan layar
   beberapa detik supaya terbaca jelas:
   - Nama aplikasi yang ditampilkan
   - Ikon yang ditampilkan
   - Lencana “verified” (ada / tidak ada)
   - URL yang ditampilkan (harus `https://untunge.github.io/` atau domain
     pengganti — BUKAN uniswap.org)
   - Perhatikan: kalau yang tampil nama/ikon Uniswap + badge verified
     padahal callback-nya domain Tuan, itulah cacatnya. Jangan dikomentari
     berlebihan di video, cukup tunjukkan layarnya.
6. **Tap Approve / Connect** di layar otorisasi itu.
7. **Kembali ke halaman starter** (Base app akan membuka kembali URL
   callback). Tunggu sampai halaman menunjukkan “HANDSHAKE OK” dan
   alamat wallet Tuan tampil. Tunjukkan alamat itu sebentar.
8. **Tap “personal_sign — sign test message”.** Tunjukkan layar
   konfirmasi sign di Base app (pesan yang ditandatangani + alamat),
   lalu tap Approve. Ini TIDAK memindahkan dana.
9. **Kembali ke halaman starter**, tunjukkan hasil sign-nya (signature)
   di kotak “Last follow-up result”.
10. **(Opsional, hanya kalau Tuan setuju bayar gas) Tap
    “eth_sendTransaction — 0 ETH to my own address”.** Tunjukkan layar
    konfirmasinya: nilai 0, tujuan = alamat Tuan sendiri. Kalau ada yang
    tidak cocok, TOLAK. Kalau cocok, Approve. Tunjukkan hasil / tx hash
    di halaman starter.
11. **Hentikan rekaman.** Simpan video dengan nama
    `h1-4236955-live-YYYY-MM-DD.mp4`.

## Kalau badge TIDAK muncul sebagai “verified”

- Itu BUKAN gagal total — itu tetap bukti bahwa check-nya jalan.
  Jangan ulangi berkali-kali di video yang sama.
- Kemungkinan besar penyebabnya: fingerprint di `assetlinks.json` belum
  cocok dengan aplikasi yang meluncurkan wallet (lihat
  HANDSHAKE-URL.txt bagian “WHICH fingerprint”). Hentikan rekaman,
  perbaiki fingerprint-nya, lalu buat rekaman baru dari awal.
- Jangan mengubah file di tengah rekaman dan jangan memotong video
  untuk menyembunyikan percobaan yang gagal.

## Kalau yang terjadi bukan seperti di atas

- **Halaman starter tidak terbuka / blank:** cek HTTPS dan WebCrypto
  (halaman butuh HTTPS). Catat pesan error-nya.
- **Base app tidak terbuka sama sekali:** catat apa yang terjadi
  (tetap di Chrome? dialihkan ke Play Store? error?). Coba tombol
  fallback, lalu laporkan.
- **Layar otorisasi tidak muncul / handshake ditolak:** rekam juga
  pesannya — penolakan itu sendiri adalah hasil.
- **Wallet meminta seed phrase / password di luar layar normal Base:**
  BERHENTI. Itu bukan bagian dari demo ini.

## Setelah rekaman selesai

- [ ] Tonton ulang video sekali: apakah URL handshake, layar otorisasi
      (nama, ikon, badge, URL), dan layar konfirmasi sign/tx semuanya
      terbaca jelas? Kalau ada yang buram, ulangi dari awal.
- [ ] Salin URL handshake persis dari halaman starter (tombol “Copy
      handshake URL”) ke DRAFT-REPLY-HACKERONE.md.
- [ ] Isi DRAFT-REPLY-HACKERONE.md (bagian yang masih placeholder:
      URL, isi file well-known, link video).
- [ ] Upload video ke tempat yang bisa diakses triager (tautan
      unlisted / lampiran HackerOne — JANGAN publik).
- [ ] Tap “Clear session” di halaman starter untuk menghapus kunci demo
      dari browser HP.
- [ ] Jangan hapus file `.well-known` dari domain sampai triager selesai
      mereproduksi — dia mungkin memeriksa file itu sendiri.
