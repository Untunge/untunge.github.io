# Limitations — honest notes for HackerOne #4236955 evidence pack

Read this before recording or replying. Nothing here is a live result.

## 1. OPEN QUESTION — which fingerprint does the production Base app compare in the web flow?

**What is verified:** the published MWP library's Android branch
returns true when `assetlinks.json` on the callback host lists
`package_name == appId` together with a fingerprint of the CALLING app
(`getClientAppSignatures()` uses `activity.callingPackage`). The
production Base APK contains `getClientAppSignatures` and
`callingPackage` (dex strings), and its JS bundle delegates
`isClientAppVerified` to the native host layer (bundle lines
3556653–3556810: parse callback URL, require `https:`, then call out).
So the check itself is real and runs in the production app.

**What is NOT verified:** in the web-initiated flow (a page in Chrome
opening `https://go.cb-w.com/wsegue?p=…`), which app counts as the
"caller" for that native check — the browser, or something else.
The JS bundle cannot answer this (the logic lives in native code, not
in the bundle), and no live web-flow test has been run yet. The pack
therefore ships `assetlinks.json` with a placeholder fingerprint and
instructions to fill in the fingerprint of the app that launches the
wallet (HANDSHAKE-URL.txt). If the first recording shows the badge as
NOT verified, the most likely cause is this fingerprint, not a
disproof of the flaw — and that recording is still evidence the check
ran. The fallback if the web path cannot be made to verify is a tiny
native starter app (same handshake, launched by an app whose own
signing fingerprint is known — the exact PoC-native path); the pack
does not include a built APK, only this note.

## 2. NOT tested live — everything in this pack is pre-live

- No handshake has ever been sent to the production Base app from
  this page. The handshake URL, the well-known files, and the
  follow-up requests have only been validated locally (JSON validity,
  JS syntax, and a Node WebCrypto round-trip of the exact crypto the
  page uses).
- The VM cannot run the Base app, cannot open `go.cb-w.com` links,
  and cannot receive the wallet's callback. Only Tuan's phone can.
- Whether `go.cb-w.com` links open the Base app (vs Coinbase Wallet,
  vs a chooser, vs the Play Store) on Tuan's phone is untested. The
  page offers the `wallet.coinbase.com` fallback host for that reason,
  and the checklist tells Tuan to record which app actually opened.
- The Base app version on Tuan's phone at recording time will be newer
  than 30.21.0 (the version statically analyzed). If Coinbase has
  shipped a fix since, the live result may differ from the static
  evidence — that is a possible outcome, and it must be reported as
  observed, not assumed away.

## 3. iOS branch is NOT demonstrated by this pack

Tuan's phone is Android. The iOS branch (AASA + iTunes metadata
lookup) is proven only at SDK level by the Python PoC. The pack
includes the AASA file so the same domain also serves the iOS file,
but no iOS recording can come from this phone. The draft reply says
this explicitly.

## 4. Session keys live in the phone browser's localStorage

The starter page generates an ephemeral ECDH keypair and keeps the
private key in `localStorage` so the session survives the round-trip
to the wallet and back. That is the same approach web dApps use, and
the key is a throwaway demo key — but it means:
- If the wallet returns the response to a different browser/profile
  than the one that started the handshake, the page will show "session
  key not found" and the follow-up buttons stay disabled. Fix: start
  over from the same browser tab (handshake again; nothing was spent).
- Tap “Clear session” on the page when the demo is done.

## 5. The triager may still reject the report

Even with a perfect recording, acceptance is not guaranteed. The
report may still be classified as social engineering or out of scope,
or the severity may be reduced (the authorization screen still shows
the callback URL, and approval still requires one user tap — the
reasons it was filed as High, not Critical). The draft reply claims
only what the video shows.

## 6. Scope and safety boundaries of this pack

- Only Tuan's own wallet, only test funds, only the example
  `com.uniswap.app` requested by the triager. No other appId, no other
  person's wallet, no real funds at risk except the small mainnet gas
  for the optional 0-ETH self-transaction.
- The `personal_sign` step is sufficient on its own: the triager asked
  for “eth_sendTransaction or personal_sign”. Do the transaction step
  only if Tuan explicitly accepts the gas cost.
- This pack does not deploy anything, does not contact HackerOne, and
  does not modify the report. Deployment, recording, and any reply are
  Tuan's steps, in that order.

## 7. Subdomain gratis variant — `untunge.github.io` (GitHub Pages)

- This variant is hosted on a FREE shared subdomain
  (`untunge.github.io`), not on a domain Tuan owns. The triager
  asked for a well-known file "served from [his] domain" — a
  GitHub Pages user site is under Tuan's own GitHub account
  (Untunge), so the files are genuinely his, but a triager may
  still question whether it counts as "his domain". That risk is
  real and is stated here, not hidden. If the triager rejects it,
  the fallback is a cheap owned domain (tens of thousands of rupiah
  per year) pointed at the same static files.
- GitHub Pages serves `.well-known/assetlinks.json` with
  Content-Type `application/json` (correct for the Android check,
  which is the branch that can be recorded from Tuan's phone).
  The `apple-app-site-association` file has no extension, and
  GitHub Pages serves extension-less files as
  `application/octet-stream`, NOT `application/json` — iOS
  requires `application/json`. The iOS branch cannot be recorded
  from an Android phone anyway (see §3), so this does not block
  the demo, but the AASA content-type on this host is not
  spec-perfect. Vercel / Netlify / Cloudflare Pages could set the
  header correctly, but they would need new accounts; GitHub Pages
  was chosen because Tuan already has the account and can deploy
  from his phone.
- The `.nojekyll` file in this pack is REQUIRED: without it,
  GitHub Pages runs Jekyll and ignores the `.well-known`
  directory, so both well-known files would 404.
- The repo is public (free GitHub Pages requires it). Anyone can
  read these files — acceptable for a PoC that will be shown to
  the triager, but no personal data, seed phrase, or key may ever
  be put in that repo.
