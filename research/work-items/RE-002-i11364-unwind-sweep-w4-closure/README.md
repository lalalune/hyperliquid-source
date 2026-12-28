# RE-002 #11364: Multi-component compiled unwind closure (`info-api`, `evm`, `assets`, `risk`)

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Tracking issues: Part of #11364 (also advances #3921 `info-api`, #3918 `evm`, #3908 `assets`, #3916 `risk`). No gate change.
- Auto-import path: `tools/unwind_registry.py` automatically imports `research/work-items/RE-002-i11364-unwind-sweep-*/results.tsv`; zero edits to `research/byte-windows.json`, any shard, or `research/progress.json`.
- Provenance: Every compiled unwind record (`range`, `cfa`, `cie`, `personality`, `lsda`, `types`) and 16-hex digest in `records.json` / `results.tsv` was produced offline by compiling each listed upstream packet's independent Rust harness with `rustc 1.95.0 (59807616e 2026-04-14)` targeting `x86_64-unknown-linux-gnu` and parsing the resulting ELF `.eh_frame` / `.gcc_except_table` with `tools/unwind_compare_115.py` (all 9 verified `same_code=True` and `relaxed=True` against `#115` outside relocation fields). Zero target unwind bytes were copied.

## Summary & Before/After Denominators

9 compiled `rustc 1.95.0` unwind records (**6 `equal`, 3 `padding`** — trailing `DW_CFA_nop` alignment only; `0` CFA/CIE/personality/LSDA/type differences; `708` FDE bytes and `493` LSDA bytes across `8` LSDAs):

| Start VA | Component | Source Packet | Code Bytes | FDE B | LSDA B | Prior `unwind_registry` | New Verdict | Digest |
| --- | --- | --- | ---: | ---: | ---: | --- | --- | --- |
| `0x229b520` | `info-api` (FP) | `RE-015-i3921-token-rows-next-229b520-115` | 565 | 84 | 61 | missing | `equal` | `85379736d6121480` |
| `0x22b38a0` | `evm` (dep) | `RE-011-i3918-block-wire-clones-115` | 620 | 60 | 45 | missing | `equal` | `7c7b8c311c9e903b` |
| `0x38c0510` | `evm` (FP) | `RE-011-i3918-system-transfer-115` | 2,851 | 84 | 129 | missing | `equal` | `a8b54a69741b2663` |
| `0x38e5d00` | `evm` (FP) | `RE-011-node115-evm-lending-position-38e5d00` | 1,964 | 84 | 93 | missing | `equal` | `082611f9bed9fc49` |
| `0x3f10ac0` | `assets` (FP) | `RE-001-node115-block-sink-and-result-take` | 336 | 84 | 16 | missing | `equal` | `1dfd571301e2faac` |
| `0x3fbb420` | `evm` (FP) | `RE-001-node115-block-sink-and-result-take` | 620 | 84 | 77 | missing | `equal` | `5cc29f3d8076068e` |
| `0x421b2e0` | `assets` (FP) | `RE-004-i3908-spot-token-name` | 331 | 60 | 0 | missing | `padding` | `d6f3a39e6d38cb60` |
| `0x447f950` | `risk` (FP) | `RE-007-node115-risk-average-samples` | 360 | 84 | 15 | `cfa-and-table` (`unwind-sweep-w1`) | `padding` | `ecca2505865c8734` |
| `0x567a810` | `evm` (FP) | `RE-011-i3918-builder-sealed-clone` | 1,853 | 84 | 57 | missing | `padding` | `657c0d8d401635fa` |

Live `tools/unwind_registry.py` coverage over registered complete-FDE `relocation_qualified` windows in `research/catalogue/byte-coverage.json` (base `c8c329c6d`):

- **`info-api` (`#3921`)**: **727 / 728 -> 728 / 728 (100.00%, `0` missing; `667 / 667` = 100.00% FP)**.
- **`evm` (`#3918`)**: **1,665 / 1,675 -> 1,670 / 1,675** (FP **611 / 616 -> 615 / 616**, dep **1,054 / 1,059 -> 1,055 / 1,059**).
- **`assets` (`#3908`)**: **1,099 / 1,114 -> 1,101 / 1,114** (FP **1,037 / 1,051 -> 1,039 / 1,051**).
- **`risk` (`#3916`)**: differing unwinds **1 -> 0** across all `1,122` registered matched windows (`0x447f950` upgraded from `cfa-and-table` to `padding`, reducing global differing unwinds from **11 -> 10**).
- **Global `unwind_registry` delta**: `+8` newly covered complete FDEs + `1` `cfa-and-table -> padding` upgrade (`+9` total `equal`/`padding` verdicts).

## Verification

```bash
(cd research/work-items/RE-002-i11364-unwind-sweep-w4-closure && sha256sum -c MANIFEST.sha256)
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w4-closure/verify.py --check
.venv/bin/python3 -B research/work-items/RE-002-i11364-unwind-sweep-w4-closure/verify.py --self-test
.venv/bin/python3 -B -m unittest tests/test_unwind_sweep_w4_closure_115.py -v
```

## Limits

- Offline compilation of `0x38c0510` and `0x567a810` substituted repo-vendored `libc 0.2.191` (`src/net-utils/vendor/libc-0.2.191`) for `libc 0.2.192` in a disposable build copy, with zero effect on compiled code (`same_code=True`, `relaxed=True`).
- The remaining 5 registered `evm` missing unwinds (`0x42100c0`, `0x298a490`, `0x2668a20`, `0x433bcf0`, `0x5441fe0`) require offline-absent crates (`const-hex 1.14.0` or `revm 41.0.0`) and are excluded honestly rather than approximated.
- No component gate in `research/progress.json` is flipped (`No gate change.`).
