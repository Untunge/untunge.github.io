# Lantern registry realm

On-chain anchor for Lantern security-inspection reports. The scanner runs
off-chain; this realm records, per inspected realm path, the latest report
hash (64 hex characters), its 0–100 score, how many times the path has been
inspected, who recorded the latest report, and the chain height.

## Package path

Deploy path on the Onyx testnet, under the deployer's own address namespace:

```
gno.land/r/g1vgwgk9s3sprcklcwf8g2g5duy5z2hspahd5zrd/lantern_registry
```

Browse it at
https://latest.testnets.gno.land/r/g1vgwgk9s3sprcklcwf8g2g5duy5z2hspahd5zrd/lantern_registry

## API

- `RegisterReport(cur realm, path string, reportHash string, score int)` —
  crossing function, free (attached coins are rejected). Validates a
  non-empty `gno.land/` path, a 64-character hex hash, and a score in
  0–100; invalid input panics and rolls back. Re-registering a path replaces
  its latest report and increments its inspection count.
- `GetReport(path string) (reportHash string, score int, inspections int, recorder address, height int64, found bool)`
- `Count() int` — distinct realm paths inspected.
- `Grade(score int) string` — A ≥ 90, B ≥ 75, C ≥ 60, D ≥ 40, else F.
- `Render(path string) string` — Markdown table for gnoweb, at most 50
  entries in stable path order, every user-supplied string sanitized with
  `gno.land/p/nt/markdown/sanitize/v0` (`TableCell`).

Storage is an AVL tree (`gno.land/p/nt/avl/v0`) keyed by inspected path. No
banker or realm value is stored, and no getter returns a pointer into
registry state.

## Test

```
cd lantern_registry
gno test ./... -v
```
