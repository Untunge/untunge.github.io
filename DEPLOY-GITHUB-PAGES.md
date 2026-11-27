# Deploy ke GitHub Pages — `untunge.github.io` (gratis)

Untuk Tuan, dari HP (Chrome). Tidak perlu komputer, tidak perlu
aplikasi tambahan, tidak perlu akun baru — pakai akun GitHub Tuan
yang sudah ada: **Untunge**.

Kenapa GitHub Pages, bukan Vercel / Netlify / Cloudflare Pages?
- Semua yang lain butuh akun baru. GitHub Pages pakai akun yang
  Tuan sudah punya.
- Gratis, HTTPS otomatis, dan file tersaji di ROOT domain — syarat
  wajib, karena file `.well-known` harus ada di
  `https://untunge.github.io/.well-known/...`, bukan di sub-path.
- Deploy bisa dari browser HP lewat github.com (cara di bawah).

## Yang paling penting: nama repo HARUS persis `untunge.github.io`

Huruf kecil, sama persis dengan username GitHub Tuan. Kalau namanya
lain (misal `mwp-demo`), alamatnya jadi
`untunge.github.io/mwp-demo/` dan file `.well-known` tidak ada di
root domain — TIDAK bisa dipakai untuk tes ini.

## Langkah deploy (di Chrome HP, login github.com sebagai Untunge)

### 1. Buat repo baru
- Buka github.com → tombol **+** (kanan atas) → **New repository**.
- Repository name: `untunge.github.io` (persis).
- Pilih **Public** (GitHub Pages gratis hanya untuk repo publik).
- JANGAN centang "Add a README file" — biarkan repo kosong.
- Tap **Create repository**.

### 2. Isi repo dengan file dari folder ini
Ada dua cara — pakai yang paling mudah buat Tuan:

**Cara A — upload (kalau file sudah ada di HP/komputer):**
- Di halaman repo kosong, tap **uploading an existing file**.
- Pilih SEMUA file di folder `evidence-pack-subdomain/` ini,
  termasuk folder `.well-known` (2 file di dalamnya) dan file
  `.nojekyll`. Lalu **Commit changes**.
- Perhatian: file/folder yang namanya diawali titik (`.well-known`,
  `.nojekyll`) kadang tidak kelihatan di pemilih file HP. Kalau ada
  yang tidak ikut ter-upload, pakai Cara B untuk file itu.

**Cara B — buat file satu per satu lewat web (paling bisa diandalkan
dari HP):**
- Di repo, tap **Add file → Create new file**.
- Untuk tiap file, ketik namanya di kotak nama file, lalu tempel
  isinya, lalu **Commit changes**:
  - `index.html`
  - `.nojekyll` (isi kosong, cukup buat file dengan nama itu)
  - `.well-known/assetlinks.json` (ketik path lengkap dengan
    garis miringnya — GitHub otomatis membuat foldernya)
  - `.well-known/apple-app-site-association`
  - `apple-app-site-association` (salinan yang sama, di root repo —
    jalur fallback yang dicoba library)
- Isi tiap file = isi file yang sama namanya di folder ini.

### 3. Isi fingerprint di `assetlinks.json` — SEBELUM merekam
- Di repo, buka `.well-known/assetlinks.json` → tap ikon pensil
  (Edit) → ganti `REPLACE-ME-WITH-CALLER-FINGERPRINT` dengan
  fingerprint SHA-256 aplikasi yang meluncurkan wallet di HP Tuan
  (Chrome, kalau handshake dimulai dari halaman web). Cara
  mendapatkannya ada di HANDSHAKE-URL.txt bagian "WHICH
  fingerprint".
- **Commit changes**. Jangan rekam sebelum ini diisi.

### 4. Aktifkan Pages
- Di repo, tap **Settings** → **Pages** (menu kiri).
- Di "Build and deployment", Source: **Deploy from a branch**,
  Branch: **main**, folder: **/ (root)** → **Save**.
- Tunggu 1–5 menit sampai GitHub selesai membangun situs.

### 5. Verifikasi — HARUS 200 sebelum merekam
Buka di Chrome HP (dan kalau bisa dari jaringan lain juga):
- `https://untunge.github.io/` → halaman starter tampil, ada URL
  handshake di layar.
- `https://untunge.github.io/.well-known/assetlinks.json` → isi JSON
  tampil, lengkap dengan fingerprint yang sudah diisi.
- `https://untunge.github.io/.well-known/apple-app-site-association`
  → isi JSON tampil.
- Kalau ada yang 404: cek nama repo (harus persis
  `untunge.github.io`), cek file sudah ter-commit, dan tunggu
  beberapa menit lagi lalu muat ulang.

### 6. Baru rekam
Ikuti RECORDING-CHECKLIST.md. Jangan hapus file dari repo sampai
triager selesai mereproduksi — dia mungkin memeriksa file itu
sendiri.

## Catatan jujur
- Repo ini **publik** (syarat Pages gratis). Semua orang bisa
  melihat file-file ini. Itu tidak apa-apa untuk PoC ini — isinya
  memang akan ditunjukkan ke triager — tapi JANGAN taruh data
  pribadi, seed phrase, atau kunci apa pun di repo ini.
- `untunge.github.io` adalah subdomain gratis milik GitHub, bukan
  domain yang Tuan miliki. Triager bisa mempertanyakannya — lihat
  LIMITATIONS.md butir 7. Kalau triager menolak karena itu, jalan
  berikutnya adalah beli domain murah (lihat README varian ini).
- File `.nojekyll` WAJIB ada di root repo. Tanpa file itu, GitHub
  Pages menjalankan Jekyll dan MENGABAIKAN folder `.well-known`,
  sehingga file well-known akan 404.
