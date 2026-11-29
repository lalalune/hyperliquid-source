# RE-001-node115-first-party-debug-wave2-census

## Scope
Live-compiled, zero-overlap, 100.00% relocation-qualified pure first-party Wave-2 census covering **69 strictly disjoint FDEs = 10,817 B** (`9,392/10,817 = 86.83%` raw-equal, `0` non-relocation diffs, `0` relaxations, `0` third-party/stdlib attribution) across **8 components** of Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Compiled offline from `#![forbid(unsafe_code)]` Rust (`harness/src/main.rs`, locked `tikv-jemallocator = "=0.6.0"`, 0 warnings) using `rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin`.

## Breakdown by Kind
- `display_fmt`: `2` FDEs / `100` B (`72` = `72.00%` raw-equal)
- `field_visitor_bytes`: `55` FDEs / `10,078` B (`8,776` = `87.08%` raw-equal)
- `field_visitor_str`: `12` FDEs / `639` B (`544` = `85.13%` raw-equal)

## Per-Component Breakdown (8 components)
| Component | FDEs | Bytes | Raw-Equal |
|---|---:|---:|---:|
| `action-dispatch` | 14 | 2,392 | 2,060 (86.12%) |
| `evm` | 8 | 2,148 | 1,951 (90.83%) |
| `action-wire` | 13 | 1,920 | 1,665 (86.72%) |
| `orderbook` | 10 | 1,536 | 1,299 (84.57%) |
| `l1-shared` | 8 | 1,062 | 919 (86.53%) |
| `assets` | 8 | 1,008 | 865 (85.81%) |
| `transport` | 6 | 651 | 561 (86.18%) |
| `node-runtime` | 2 | 100 | 72 (72.00%) |
| **Total** | **69** | **10,817** | **9,392 (86.83%)** |

## Deduplicated Bodies & Disjointness
- `bodies.bin`: `4,348 B` deduplicated across `27` unique compiled ELF function sections (`SHA-256: 72ea3d86a75b0f3fb02c94040739eda6fd99294e53afa649b826449ec67edb25`).
- Wave-15 consolidation-safe ID prefix: `node115-fp-dbg-w2-*`.
- Every window matches an exact FDE extent in `work/index/node-115-fde.tsv`, references its authentic `.rodata`/`.data.rel.ro` variant/field string in node #115, passes `tools/byte_progress.py::compare` (`SHT_RELA` kind/addend) with `0` non-relocation diffs, and has `0` overlaps internally, against live Wave-14 `research/byte-windows.json` (`56,329` windows), and against all sibling compiled-byte/census JSONs.

## Verification
- `sha256sum -c MANIFEST.sha256`
- `PYTHONDONTWRITEBYTECODE=1 python3 verify.py --rebuild --self-test`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_first_party_debug_wave2_census_115 -v`
