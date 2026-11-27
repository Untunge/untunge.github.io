# Evidence pack — live verification for HackerOne #4236955
# (SUBDOMAIN GRATIS variant — GitHub Pages `untunge.github.io`)

> Salinan deploy-ready dari `evidence-pack/` untuk pilihan Tuan
> "Pakai subdomain gratis dulu" (27 Nov 2026 22:15 WIB). Satu-satunya
> perubahan dari paket asli: domain `0xbanu.ai` (placeholder, tidak
> bisa dipakai — Tuan tidak kontrol hosting/DNS-nya) diganti
> `untunge.github.io`, dan ada tambahan `.nojekyll` +
> `DEPLOY-GITHUB-PAGES.md`. Isi PoC, URL handshake, dan fingerprint
> placeholder TIDAK berubah. Folder `evidence-pack/` asli tidak diubah.

Report: **Coinbase, #4236955 — “Verified-badge spoofing in Base Wallet MWP
authorization — appId verification is self-attestation” (R2-MWP-01, High)**.
Prepared: 27 Nov 2026, at Tuan's approval (“Ya, siapkan paket buktinya”,
21:53 WIB). **Nothing in this pack has been submitted to HackerOne.**
The draft reply is a draft; the recording has NOT been made yet.

## What the triager asked for (h1_analyst_tan, 26 Nov 2026 23:23 WIB)

The Python PoC re-implements the verification logic and the link to the
Base app came from static analysis, so the behaviour has not been shown
in the production app. The triager asked for a screen recording on a
device running the current Base app (App Store / Google Play) showing:

1. Tuan's own page/app starting an MWP handshake that claims a
   third-party dApp's `appId`, with Tuan's domain as the callback;
2. the authorization screen that appears (name, icon, verified badge,
   and the URL shown);
3. the confirmation screen for a follow-up `eth_sendTransaction` or
   `personal_sign` request from that session, using only Tuan's own
   wallet and test funds;
4. plus the exact handshake URL sent and the well-known file served
   from Tuan's domain.

Review does not continue until this is sent. No deadline was given.
Acceptance is NOT guaranteed — the triager may still classify the issue
as social engineering or out of scope. If accepted, the High tier is
$1,000–$6,000.

## What is in this pack

| File | What it is |
|---|---|
| `index.html` | Starter page (deploy at the domain root). Builds a real MWP handshake claiming `com.uniswap.app` with callback `https://untunge.github.io/`, shows the exact handshake URL on screen, handles the wallet's return, and can issue the follow-up `personal_sign` / `eth_sendTransaction` (0 ETH to self). No external dependencies; plain WebCrypto. |
| `.well-known/apple-app-site-association` | iOS well-known file (victim `appId` under the demonstrator's own team-id prefix). Android phone cannot demo iOS — included for completeness. |
| `.well-known/assetlinks.json` | Android well-known file (victim `package_name` + caller fingerprint placeholder — MUST be filled in, see below). |
| `HANDSHAKE-URL.txt` | How the handshake URL is built, the exact JSON, the well-known files with curl checks, which fingerprint goes into `assetlinks.json`, and the deploy checklist. |
| `RECORDING-CHECKLIST.md` | Step-by-step for Tuan on the phone (Bahasa Indonesia), including safety rules and what to do if the badge does not show. |
| `DRAFT-REPLY-HACKERONE.md` | Draft HackerOne comment in English, ready to paste — with placeholders for the exact URL, the well-known file contents, and the video link. No live results are claimed. |
| `LIMITATIONS.md` | Honest list of what is verified locally vs what is still untested live, and the risks. |
| `DEPLOY-GITHUB-PAGES.md` | (Variant-only) Step-by-step deploy to GitHub Pages from Tuan's phone. |
| `.nojekyll` | (Variant-only) Empty file — REQUIRED so GitHub Pages does not ignore `.well-known`. |

## What is still needed from Tuan

1. **Domain / hosting.** This variant uses Tuan's free GitHub Pages
   site `untunge.github.io` (GitHub account Untunge — no new account
   needed). It serves files at the root, including `/.well-known/`,
   over HTTPS. See DEPLOY-GITHUB-PAGES.md for the deploy steps. If
   Tuan later gets a domain he owns, replace `untunge.github.io` in
   `index.html` (`CONFIG.callback`), in both well-known files' host
   (the files themselves have no host in them — they are served from
   the domain), in `HANDSHAKE-URL.txt`, and in the draft reply. All
   of them must match.
   they are served from the domain), in `HANDSHAKE-URL.txt`, and in the
   draft reply. All of them must match.
2. **Caller fingerprint for `assetlinks.json`.** The file ships with
   `REPLACE-ME-WITH-CALLER-FINGERPRINT`. See HANDSHAKE-URL.txt —
   fill it with the SHA-256 fingerprint of the app that launches the
   wallet on Tuan's phone (Chrome, if the page path is used).
3. **The phone recording** (RECORDING-CHECKLIST.md). Only Tuan can do
   this: it needs the latest Base app and his own wallet on his phone.
4. **HackerOne password update.** The saved HackerOne password was
   rejected on 26 Nov — it must be updated via Secure Vault before
   replying/uploading in the browser. (The HackerOne API token used for
   the earlier read-only checks was used once and discarded, not stored.)

## Deploy (summary — full steps in DEPLOY-GITHUB-PAGES.md)

1. Buat repo publik bernama persis `untunge.github.io` di akun GitHub
   Untunge, upload semua file folder ini (termasuk folder
   `.well-known` dan file `.nojekyll`), lalu aktifkan Pages dari
   branch `main`.
2. Isi dulu fingerprint pemanggil di `.well-known/assetlinks.json`
   (ganti `REPLACE-ME-WITH-CALLER-FINGERPRINT`) SEBELUM merekam.
3. Upload `.well-known/apple-app-site-association` (juga copy ke
   `/apple-app-site-association`).
4. Verify: `https://untunge.github.io/` dan kedua file `.well-known`
   harus 200, lalu cek dari browser HP; pastikan Base app terbaru
   dari Google Play.

## Local verification performed on 27 Nov 2026 (VM, no live wallet)

- [x] `R2-mwp-appid-spoof.py` re-run: exit 0 — iOS attacker True,
      Android attacker True, both controls False
      (“VERIFICATION IS SELF-ATTESTATION”).
- [x] Both well-known files parse as valid JSON (`python3 -m json.tool`).
- [x] AASA content matches the PoC exactly (same `appID` shape and
      team-id prefix handling); `assetlinks.json` matches the PoC's
      relation/target shape.
- [x] Starter page JavaScript syntax-checked (`node --check` on the
      extracted script) and its crypto exercised in Node (WebCrypto):
      ECDH P-256 key generation, SPKI export, handshake-URL build and
      decode round-trip, AES-GCM encrypt/decrypt round-trip in the Tink
      format (12-byte nonce prefix, AAD `"encrypted data"`), and a
      simulated wallet-return parse. All passed — see verification log
      below.
- [x] Starter page fetched over local HTTP and confirmed served
      (200, correct content).

Verification log (27 Nov 2026, local only):
```
$ python3 poc/R2-mwp-appid-spoof.py
[iOS]     attacker domain, victim appId -> verified = True
[iOS]     legit domain,    victim appId -> verified = True
[Android] attacker domain, victim appId, caller=attacker cert -> verified = True
[Android] attacker domain, victim appId, caller=other cert   -> verified = False (control: must be False)
[Android] attacker domain, unlisted appId                 -> verified = False (control: must be False)
RESULT: VERIFICATION IS SELF-ATTESTATION — any domain owner can obtain 'verified' for any appId.
$ python3 -m json.tool evidence-pack/.well-known/assetlinks.json
$ python3 -m json.tool evidence-pack/.well-known/apple-app-site-association
  (both valid JSON)
$ node --check <extracted page script>  → OK
$ node crypto self-test (handshake build/decode + AES-GCM round-trip) → OK
```

## What was verified from the SDK (not guessed)

- Handshake URL form `https://go.cb-w.com/wsegue?p=<base64(JSON)>`
  (fallback `https://wallet.coinbase.com/wsegue`), handshake JSON
  fields, `sender` = base64(SPKI), timestamp = epoch millis, handshake
  NOT encrypted — from `docs/docs/spec/handshake.md`,
  `docs/docs/spec/messages.md`, `docs/docs/spec/messages-example.md`,
  `docs/docs/spec/encryption.md` in `repos/coinbase_wallet-mobile-sdk`.
- Follow-up encryption: raw ECDH shared secret, AES-GCM, AAD
  `"encrypted data"`, Tink nonce-prefix format; `personal_sign`
  params `{"address","message"}`; `eth_sendTransaction` params
  (SendTransaction fields) — from the Android client SDK source
  (`CoinbaseWalletSDK.kt`, `RequestConverter.kt`,
  `MessageConverter.kt`, `Cipher.kt`, `PublicKeySerializer.kt`,
  `Web3JsonRPC.kt`, `Action.kt`, `Account.kt`, `DateSerializer.kt`).
- The production Base app's JS bundle delegates `isClientAppVerified`
  to a native function (bundle lines 3556653–3556810): it parses the
  callback URL, requires `https:`, then calls out to the host layer.
  The native signature source (`getClientAppSignatures` /
  `callingPackage`) is confirmed present in the APK's dex strings.
  Which exact fingerprint the production app compares in the
  **web-initiated** flow is NOT determinable from the JS bundle — see
  LIMITATIONS.md #1. That is the main open question the recording will
  settle.

## Do NOT do with this pack

- Do NOT deploy it to a domain Tuan does not control.
- Do NOT use it against anyone else's wallet, and do NOT claim any
  appId other than the triager-requested example `com.uniswap.app`.
- Do NOT submit or contact HackerOne with it until Tuan has the
  recording and approves the exact reply text.
- Do NOT treat the iOS branch as demonstrated: Tuan's phone is
  Android, so only the Android branch can be recorded live.
