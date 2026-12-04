# Lantern — Realm Safety Inspector for Gno.land

**Paste a realm path. Lantern fetches its source from the chain, checks it
against the interrealm traps that actually bite, and grades what it finds.
No wallet, no backend, one click.**

Built for the Gnome Tavern Hackathon by Gno.land (DoraHacks).

**Live demo:** https://untunge.github.io/lantern/ — scan a realm in one
click, no wallet needed.

## The problem

Gno.land's superpower is that smart-contract source lives on-chain — what you
read is exactly what runs. But reading a realm cold, hunting for the handful
of interrealm mistakes that lose money, is slow and error-prone:

- a payable function that trusts `OriginSend` without proving a direct user
  call, so an intermediary realm can deposit on your behalf and keep the mint;
- authorization against an address *parameter* anyone can spoof;
- `IsUser()` where `IsUserCall()` was needed, so `maketx run` slips through;
- a banker persisted in state, `GetCoins` on a caller-supplied address,
  `OriginCaller` (the `tx.origin` equivalent) used for auth;
- unsanitized user strings rendered into gnoweb Markdown;
- unbounded iteration that bricks a realm as its state grows;
- `math/rand` deciding who wins.

Lantern automates the first pass.

## How it works

1. **Fetch.** The browser queries the Onyx testnet RPC (`vm/qfile` ABCI query,
   CORS-open) for the realm's file list, then each `.gno` source file. A
   paste-source mode covers undeployed code.
2. **Inspect.** A dependency-free rule engine (`src/scanner.js`, ~1,280 lines,
   runs in browser and Node) masks comments/strings, extracts functions,
   resolves local guard helpers transitively, and tracks taint sequentially.
3. **Grade.** Nine conservative, heuristic rules produce severity-graded
   findings with file:line, an explanation, and a fix. Score starts at 100
   (critical −25, high −15, medium −8, low −3, info −1), grade A–F.
   Reports export as JSON or Markdown.
4. **Anchor.** The report's SHA-256 hash (over a canonical, timestamp-free
   serialization) can be registered in Lantern's own registry realm on Onyx,
   building a public, verifiable inspection history.

## The nine rules

| Rule | Severity | Trap |
|---|---|---|
| `origin-send-without-user-call` | critical | `OriginSend` read without `IsUserCall`/`AssertOriginCall` |
| `auth-by-address-parameter` | critical | Authorization compares a spoofable address parameter |
| `is-user-only-auth` | high | Sensitive function authorizes with `IsUser()` only |
| `banker-stored-in-state` | high | Banker persisted in a global or struct field |
| `origin-caller-auth` | high | `OriginCaller` used for authorization |
| `get-coins-caller-address` | medium | `GetCoins` on a caller/parameter address |
| `render-unsanitized-input` | medium | User/state string rendered without sanitization |
| `unbounded-iteration` | medium | Unbounded loop over a global collection in Render/crossing |
| `math-rand-for-value` | medium | `math/rand` decides value, winner, or draw |

## Dogfooding results (Onyx, 4 Dec 2026)

- Lantern's own registry realm: **100 (A), 0 findings** — it passes its own scan.
- `gno.land/r/sys/users`: **100 (A), 0 findings** (7 files, 788 lines).
- `gno.land/r/gnoland/wugnot`: **100 (A)** — its `runtime.AssertOriginCall()`
  guard and numeric balance rendering are correctly recognized as safe.
- `gno.land/r/gnoland/blog`: **47 (D)** — legacy `OriginCaller` admin checks
  and unsanitized rendering flagged for review.

## Registry realm

```
gno.land/r/g1vgwgk9s3sprcklcwf8g2g5duy5z2hspahd5zrd/lantern_registry
```

Browse: https://latest.testnets.gno.land/r/g1vgwgk9s3sprcklcwf8g2g5duy5z2hspahd5zrd/lantern_registry

Live on the Onyx testnet (chain `onyx-1`), deployed 4 Dec 2026:

- Deploy tx `QHj8DZJg9yM2g/C8TSasTh3mcqHuhPi6Slhf/DCdc1s=` at height 1617941
  (package status `live`).
- First anchored report: `gno.land/r/gnoland/wugnot`, score 100 (A),
  report hash `02f43c833a0496daf097dcabdb373f8d644c11f0fafc7eb14c229d689a957a14`,
  tx `b23wl/2fnTyve01DuaX027CCDJOJkRbMtXJcFF+XNt4=` at height 1617966.

`RegisterReport(cur realm, path, reportHash, score)` records the latest
report per inspected path (AVL storage, bounded sanitized `Render`, attached
coins rejected). See [realm/README.md](realm/README.md).

## Run it locally

```sh
# frontend (any static server)
python3 -m http.server 8000
# open http://localhost:8000

# scanner tests (Node 24, zero dependencies)
node --test        # 37 tests

# registry realm tests (gno v1.8.1)
cd realm/lantern_registry
gno test ./... -v  # 7 tests
```

## Architecture

```
index.html + assets/     static frontend, no backend, no tracking
src/scanner.js           rule engine (browser + Node, zero dependencies)
test/scanner.test.mjs    37 fixture tests: every rule, vulnerable + safe
realm/lantern_registry/  Gno registry realm + 7 tests
```

## Honest limitations

- **Heuristic, not a formal audit.** Static pattern/taint checks can miss
  bugs and can flag safe code. A clean Lantern report is a good sign, never a
  guarantee. Always read the source before trusting a realm with value.
- Rules are deliberately conservative: one finding per rule per function,
  guard helpers resolved, numeric results don't taint, comments/strings masked.
- The registry records report hashes; it does not verify the scan itself.
  Anyone can anchor any hash — the value is a public, timestamped history,
  not a trust oracle.

## License

MIT
