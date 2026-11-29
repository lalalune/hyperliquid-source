# RE-001-node115-first-party-debug-wave1-census

## Scope
Live-compiled, zero-overlap, 100.00% relocation-qualified pure first-party Wave-11 census covering **812 strictly disjoint FDEs = 24,816 B** (`21,087/24,816 = 84.97%` raw-equal, `0` non-relocation diffs, `0` relaxations, `0` third-party/stdlib attribution) across **16 components** of Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Compiled live from a single pure-std `#![forbid(unsafe_code)]` Rust source (`main.rs`, 0 external crates.io dependencies, 0 warnings) using:
`rustc +1.95.0 --edition=2021 --crate-name fp_debug_w1 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps`

## Breakdown by Kind
- **`#[derive(Debug)]` `core::fmt::Debug::fmt` (`16` FDEs / `4,916` B, `4,365/4,916 = 88.79%` raw-equal)**:
  - `fees`: `<&ValidateCrossSupportAddArgs as Debug>::fmt` (`0x36ccc20`, `590 B`), `Discount::fmt` (`0x3713980`, `293 B`)
  - `risk`: `<&&Position as Debug>::fmt` (`0x44dbc30`, `191 B`)
  - `orderbook`: `<&LevelKey as Debug>::fmt` ×2 (`0x241e7a0`, `0x51ad1c0`; `296 B`), `<&&BookOrderKey as Debug>::fmt` ×2 (`0x241f9e0`, `0x5940ce0`; `299 B`), `<&&Oid as Debug>::fmt` (`0x5941950`, `299 B`)
  - `assets`: `Spot::fmt` (`0x564b330`, `293 B`), `<&Spot as Debug>::fmt` (`0x4d9b0a0`, `296 B`)
  - `foundation`: `base::Time::fmt` ×4 (`0x243c1b0`, `0x2786fb0`, `0x44e5af0`, `0x51d0f70`; `293 B`), `<&base::Time as Debug>::fmt` (`0x3d52360`, `296 B`)
  - `l1-shared`: `<&Unverified as Debug>::fmt` (`0x5b08b00`, `296 B`)
- **`#[derive(Deserialize)]` `serde::de::Visitor::expecting` (`796` FDEs / `19,900` B, `16,722/19,900 = 84.03%` raw-equal)**:
  - 269 strictly-vetted pure first-party Hyperliquid struct/enum/tuple-struct/variant expecting methods (`25 B` each), excluding all third-party/alloy/revm/jsonrpsee/generic types (`AccessList*`, `AccountOverride`, `BlockOverrides`, `Header`, `Helper`, `HumanReadableRepr`, `InvalidRequest`, `LogData`, `Request`, `TransactionRequest`, `Withdrawal`, `Entry`, `Range`, `Point`).

## Per-Component Breakdown (16 components)
| Component | FDEs | Bytes | Raw-Equal |
|---|---:|---:|---:|
| `action-wire` | 234 | 5,850 | 4,915 (84.02%) |
| `exchange` | 151 | 3,775 | 3,171 (84.00%) |
| `risk` | 120 | 3,166 | 2,645 (83.54%) |
| `foundation` | 55 | 2,718 | 2,364 (86.98%) |
| `orderbook` | 17 | 1,789 | 1,587 (88.71%) |
| `assets` | 38 | 1,489 | 1,284 (86.23%) |
| `fees` | 17 | 1,258 | 1,096 (87.12%) |
| `l1-shared` | 32 | 1,071 | 916 (85.53%) |
| `dex-registry` | 36 | 900 | 756 (84.00%) |
| `node-runtime` | 27 | 675 | 567 (84.00%) |
| `evm` | 26 | 650 | 546 (84.00%) |
| `bridge` | 24 | 600 | 504 (84.00%) |
| `consensus` | 15 | 375 | 316 (84.27%) |
| `vaults` | 15 | 375 | 315 (84.00%) |
| `abci` | 3 | 75 | 63 (84.00%) |
| `storage` | 2 | 50 | 42 (84.00%) |
| **Total** | **812** | **24,816** | **21,087 (84.97%)** |

## Deduplicated Bodies & Disjointness
- `bodies.bin`: `4,203 B` deduplicated across `63` unique compiled ELF function sections (`SHA-256: 5fdccab2f998342da26134618e86639abf2a8de7d1ce5670d4dc4848b2e08cc1`).
- Wave-11 consolidation-safe ID prefix: `node115-fp-dbg-w1-*`.
- Every window matches an exact FDE extent in `work/index/node-115-fde.tsv`, loads its authentic RIP-relative `.rodata` type/expecting string in node #115, passes `tools/byte_progress.py::compare` (`SHT_RELA` kind/addend) with `0` non-relocation diffs, and has `0` overlaps internally, against live Wave-10 `research/byte-windows.json` (`38,679` windows), and against all sibling compiled-byte/census JSONs.

## Verification
- `sha256sum -c MANIFEST.sha256`
- `PYTHONDONTWRITEBYTECODE=1 python3 verify.py --rebuild --self-test`
- `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_first_party_debug_wave1_census_115 -v`
