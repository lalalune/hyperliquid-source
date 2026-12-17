# RE-010 #3924 · Zero-peeking peer and held-out relocation placements for `action-dispatch`

Target binary: Linux x86-64 `artifacts/node/115/hl-node` (105,896,032 bytes), SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All analysis is static and offline; the captured node binary is never executed.

## Scope and methodology

This packet covers aligned first-party `action-dispatch` relocation windows in
`research/byte-windows.json` (173 relocation-bearing windows) using two strictly blind
prediction passes, freezing all destination predictions prior to verifying against any
placed window's target `.text` bytes:

1. **`peer_witness` (663 placed slots):** Uses the pinned peer-relocation reconstruction
   algorithm (`RE-002-node115-sysroot-peer-relocations/rebuild.py`, SHA-256
   `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`) across multi-copy
   `action-dispatch` peer groups with strictly disjoint witness (`37` windows) and peer
   (`60` windows) partitions, plus FDE-length-verified `near_calls` distance transfer.
2. **`heldout_symbol_band4` (135 placed slots) / `heldout_symbol_global` (176 placed slots):**
   Resolves unique shared runtime/stdlib/alloc/unwind callees (`memcmp`, `_Unwind_Resume`,
   `panic_in_cleanup`, `panic_bounds_check`, etc.) strictly from held-out non-`action-dispatch`
   witness windows (`component != "action-dispatch"`) in `research/byte-windows.json` on
   non-witness `action-dispatch` windows.

Every unverified or mismatched proposal (120 slots, primarily per-specialization peer callees
differing across copies) reverts cleanly to its four unlinked compiler zero bytes and remains
honestly masked in the surviving relocation list (`883` surviving relocations).

## Verified results

| Metric | Value |
| --- | ---: |
| Baseline `action-dispatch` relocation windows | 173 |
| Disjoint peer witness windows | 37 |
| Upgraded windows (`placed.bin`) | **110** (`134,511 B`) |
| Newly 100% raw-equal windows (0 surviving relocations) | **2** (`490 B`) |
| Proposed / placed / rejected relocation slots | **1,094 / 974 / 120** |
| Surviving relocations (honestly retained masked) | 883 |
| Raw-equal bytes gain | **+3,772 B** (`127,512 -> 131,284 B`) |
| Staged `action-dispatch` `byte_progress.load_coverage` | `181` windows, `10` raw-equal, `175,009 / 180,126 B` (97.16%) |

## Negative controls and reproduction

```sh
python3 research/work-items/RE-010-i3924-action-dispatch-peer-relocations/rebuild.py --check --stage-check
python3 -O -m unittest -v tests/test_action_dispatch_i3924_peer_relocations_115.py
(cd research/work-items/RE-010-i3924-action-dispatch-peer-relocations && sha256sum -c MANIFEST.sha256)
```

* Strict witness/placed disjointness (`witness_vas & placed_vas == set()`).
* Reversibility verified on `110/110` upgraded windows.
* `+8 B` destination shift rejected on `974/974` placed slots.
* 1-bit unmasked flip rejected on `110/110` upgraded windows.
* Zero host-dependent runtime metadata (`platform.python_version()`, timestamps, local paths)
  is embedded in `comparison.json`, guaranteeing cross-host determinism across Python 3.12+ CI
  and local hosts.

## Evidence

Change types: non-ui

Test results: See `offline.log` for full `--check`, `--stage-check`, `unittest -O`, and
`MANIFEST.sha256` verification output.
