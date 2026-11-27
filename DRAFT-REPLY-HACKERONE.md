# Draft reply to HackerOne #4236955 — DO NOT PASTE YET

Status: DRAFT. Fill in every [PLACEHOLDER] only after the recording is
done and Tuan approves the exact text. Do NOT claim any live result
that has not been recorded.

---

Hi @h1_analyst_tan,

Thank you for the feedback. Here is the live demonstration against the
production Base app, recorded on my own Android device:

**Device / app**
- Device: Itel P55 (Android), Base app version [BASE_APP_VERSION] from
  Google Play, logged into my own wallet (address [WALLET_ADDRESS]).
- Recording (single take, no cuts): [VIDEO_LINK]

**What the recording shows**
1. My own page at https://untunge.github.io/ starts an MWP handshake claiming
   the third-party dApp `com.uniswap.app`, with my domain as the callback.
2. The Base authorization screen appears and shows:
   - Name shown: [NAME_SHOWN]
   - Icon shown: [ICON_SHOWN — e.g. the Uniswap icon]
   - Verified badge: [VERIFIED_BADGE_SHOWN — yes/no]
   - URL shown: https://untunge.github.io/
3. After I approve, the session continues from the same handshake, and
   the recording shows the confirmation screen for a follow-up
   [personal_sign / eth_sendTransaction] request from that session,
   using only my own wallet and test funds. The transaction (if shown)
   sends 0 ETH to my own address.

**Exact handshake URL sent**
```
[HANDSHAKE_URL — copy from the starter page, "Copy handshake URL"]
```
Decoded, the handshake message is:
```json
[HANDSHAKE_JSON — copy from the starter page textarea]
```

**Well-known file served from my domain**
`https://untunge.github.io/.well-known/assetlinks.json` (HTTP 200,
Content-Type: application/json):
```json
[ASSETLINKS_JSON — exact served content]
```
`https://untunge.github.io/.well-known/apple-app-site-association` (HTTP 200,
Content-Type: application/json):
```json
[AASA_JSON — exact served content]
```

**Notes**
- The claimed `appId` (`com.uniswap.app`) is only the worked example
  from the report; the flaw does not depend on which trusted appId is
  claimed. The page is hosted on my GitHub Pages site
  untunge.github.io — it is not affiliated with Uniswap, and the file
  above is served from my own GitHub Pages site, not Uniswap's.
- The Android branch is demonstrated live here. The iOS branch was
  shown at SDK level in the PoC only (I do not have an iOS device);
  both branches use the same `@coinbase/mobile-wallet-protocol-host`
  library.
- No other person's wallet or funds were involved at any point.

Please let me know if you need anything else to continue the review.

Thanks,
@0xbhanu

---

## Pre-send checklist (for Tuan — do not paste this part)

- [ ] Video watched once end-to-end: handshake URL, authorization
      screen (name, icon, badge, URL) and the follow-up confirmation
      screen are all clearly readable.
- [ ] All [PLACEHOLDERS] above filled in with the REAL values from the
      recording (not the examples in this file).
- [ ] If the badge did NOT show as verified, say so honestly in the
      reply (fill in VERIFIED_BADGE_SHOWN: no) and describe what the
      screen actually showed — do not claim a result the video does not
      show.
- [ ] The well-known files are still live on the domain (the triager
      may fetch them himself).
- [ ] HackerOne password updated via Secure Vault first (the saved
      password was rejected on 26 Nov).
