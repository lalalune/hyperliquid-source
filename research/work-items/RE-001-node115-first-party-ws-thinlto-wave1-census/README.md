# RE-001-node115-first-party-ws-thinlto-wave1-census

## Scope
Live-compiled, zero-overlap, 100.00% relocation-qualified, direct-`.rodata`-proven pure first-party Wave-19 workspace `.rlib` + `bin` ThinLTO census covering **53 strictly disjoint FDEs = 14,907 B** (`13,207/14,907 = 88.60%` raw-equal, `0` non-relocation diffs, `0` relaxations, `0` third-party/stdlib attribution) across **12 components** of Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Compiled offline from `#![forbid(unsafe_code)]` workspace Rust (`harness/lib_fp` + `harness/bin_fp`, locked `rmp = "=0.8.14"`, `rmp-serde = "=1.3.0"`, `serde = "=1.0.229"`, `serde_json = "=1.0.154"`, `tikv-jemallocator = "=0.6.0"`, 0 warnings) using `rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin`.

## Breakdown by Kind
- `debug_fmt`: `8` FDEs / `793` B (`673` = `84.87%` raw-equal)
- `serialize`: `6` FDEs / `1,110` B (`1,011` = `91.08%` raw-equal)
- `visitor_visit_seq`: `39` FDEs / `13,004` B (`11,523` = `88.61%` raw-equal)

## Per-Component Breakdown (12 components)
| Component | FDEs | Bytes | Raw-Equal |
|---|---:|---:|---:|
| `risk` | 10 | 3,211 | 2,849 (88.73%) |
| `bridge` | 6 | 2,154 | 1,942 (90.16%) |
| `evm` | 4 | 1,686 | 1,492 (88.49%) |
| `fees` | 6 | 1,626 | 1,439 (88.50%) |
| `exchange` | 3 | 1,503 | 1,327 (88.29%) |
| `consensus` | 3 | 1,083 | 967 (89.29%) |
| `staking` | 3 | 1,083 | 967 (89.29%) |
| `action-wire` | 3 | 729 | 634 (86.97%) |
| `l1-shared` | 2 | 722 | 643 (89.06%) |
| `transport` | 3 | 444 | 397 (89.41%) |
| `node-runtime` | 3 | 372 | 312 (83.87%) |
| `orderbook` | 7 | 294 | 238 (80.95%) |
| **Total** | **53** | **14,907** | **13,207 (88.60%)** |

## Deduplicated Bodies & Disjointness
- `bodies.bin`: `3,161 B` deduplicated across `11` unique compiled ELF function sections (`SHA-256: d20554c5cc7c830423dd678ef41b3d691aedcc32ebe6c71bb12ab58e1b4750e0`).
- Wave-19 consolidation-safe ID prefix: `node115-fp-wst-w1-*`.
- Every window matches an exact FDE extent in `work/index/node-115-fde.tsv`, embeds a verified authentic Hyperliquid `.rodata`/`.data.rel.ro` struct/enum anchor (`struct UserAndUsd with 2 elements`, `struct RawMarginTable with 2 elements`, `Isolated`/`Cross`, `Bid`/`Ask`, `Ip`, `pxs`, etc.), passes `tools/byte_progress.py::compare` (`SHT_RELA` kind/addend) with `0` non-relocation diffs, and has `0` overlaps internally, against live Wave-18 `research/byte-windows.json` (`58,037` windows), against staged Wave-19 `wave19-unmined-crates`, and against all sibling JSONs.

## Verification
- `sha256sum -c MANIFEST.sha256`
- `PYTHONDONTWRITEBYTECODE=1 python3 verify.py --rebuild --self-test`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_first_party_ws_thinlto_wave1_census_115 -v`
