# RE-010 #3912 · Zero-peeking relocation placements for uncovered `action-wire` windows

Target binary: Linux x86-64 `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All analysis is static and offline; the captured node binary is never executed.

## Scope and disjointness

This packet covers uncovered first-party `action-wire` windows in `research/byte-windows.json`
that are strictly disjoint from `RE-005-i3912-action-wire-peer-relocations` (193 peer-group
windows). Zero target `.text` bytes inside any `action-wire` window are inspected while
generating predictions; every predicted destination VA is frozen prior to verification.

## Blind placement rules

1. **`rodata_expecting_desc` (260/260 slots, 0 rejected):** Two-tier exact `.rodata` string
   matching for all 260 uncovered `serde::de::Visitor::expecting` windows (excluding `tuple `
   prefixes for `struct ` descriptions, ` with `/`::` suffixes, and tier-2 CamelCase identifier
   continuations). Every `Visitor::expecting` window upgrades to **100% raw-equal** (0 surviving
   relocations).
2. **`pinned_serde_table_va` (118/118 slots, 0 rejected):** Places the pinned `.data.rel.ro`
   `FIELDS`/`VARIANTS` slice table VA (`table_va` from the authenticated serde census
   `records.json`) into the final PC32 `lea` relocation of each uncovered serde `visit_*` window.
3. **`heldout_symbol_band4` (74 slots) / `heldout_symbol_global` (12 slots, 0 rejected):**
   Resolves unique shared runtime/alloc/crypto/unwind callees strictly from held-out
   non-`action-wire` witness windows (`component != "action-wire"`) in `research/byte-windows.json`.

## Verified results

| Metric | Value |
| --- | ---: |
| Uncovered `action-wire` relocation windows evaluated | 478 |
| Upgraded windows (`placed.bin`) | **390** (`88,221 B`) |
| Newly 100% raw-equal windows (0 surviving relocations) | **260** (`6,500 B`) |
| Proposed / placed / rejected relocation slots | **464 / 464 / 0** (100.00% precision) |
| Surviving relocations (honestly retained masked) | 618 |
| Raw-equal bytes gain | **+1,852 B** (`83,969 -> 85,821 B`) |
| Staged `action-wire` `byte_progress.load_coverage` | `671` windows, `261` raw-equal, `218,274 / 226,736 B` |

## Negative controls and reproduction

```sh
python3 research/work-items/RE-010-i3912-action-wire-remaining-relocations/rebuild.py --check --stage-check
python3 -O -m unittest -v tests/test_action_wire_i3912_remaining_relocations_115.py
(cd research/work-items/RE-010-i3912-action-wire-remaining-relocations && sha256sum -c MANIFEST.sha256)
```

* Reversibility verified on `390/390` upgraded windows (zeroing placed 4-byte fields reproduces
  the exact original pinned `source_body_sha256`).
* `+8 B` destination shift rejected on `464/464` placed slots.
* 1-bit unmasked flip rejected on `390/390` upgraded windows.
* Zero host-dependent runtime metadata (`platform.python_version()`, timestamps, local paths)
  is embedded in `comparison.json`, guaranteeing cross-host determinism across Python 3.12+ CI
  and local hosts.

## Evidence

Change types: non-ui

Test results: See `offline.log` for full `--check`, `--stage-check`, `unittest -O`, and
`MANIFEST.sha256` verification output.

### #3912 witness recheck at 68481418fab4

Replaying the remaining action-wire placements stopped at the digest of
`RE-010-node115-transfer-handlers/records.json`. Comparing that witness at
`82185e316e` and `2d5a449dce` shows one change to `transfers_sha256`.
The relocation records, code hashes and boundary records are identical.
The witness file digest in `inputs.json` now follows the updated source
binding. The original placement results, rejected bytes and comparison
file are unchanged. The [offline recheck](witness-recheck.txt) reproduces
all 476 placements across 391 windows with the digest guard enabled.

Five related tests compared unplaced sources to subsequent Wave 1 links.
They now follow the saved `prior_candidate` records, requiring the same
window ID, component, target, bounds and target digest at every step,
then check the original source and relocation evidence. The Wave 1 tests
independently check the newer placements.
