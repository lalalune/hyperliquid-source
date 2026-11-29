# RE-001: Node #115 First-Party `serde::Serialize` Wave 4 (`K1`/`K2`/`K2S`/`K3` Core-Engine Structs) ThinLTO Census

- **Task**: `RE-001` (first-party compiled-byte reconstruction)
- **Target**: `artifacts/node/115/hl-node` (Linux x86-64 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.229"`, `serde_json = "=1.0.140"`, `rmp-serde = "=1.3.0"`
- **Consolidation prefix**: `node115-fp-ser4-*`

## Summary

Wave 4 extends the Wave 1–3 `CollectStrTrigger` + `pin_ser` + `K1`/`K2`/`K2S` struct-layout framework with **`K3`** (`#[inline(never)] fn k3_serialize_field(&mut st, &self.field)` modeling outlined `#[serde(skip_serializing_if = "Option::is_none")]` / specialized `SerializeStruct` field helpers) to reconstruct **50 curated, strictly first-party Hyperliquid core-engine struct families** — including `ExchangeState` (`0x3c2f460`, `2,653 B`), `ExchangeAbciParams` (`2,628 B`), `ExchangeUserLimits` (`2,032 B`), `OrderBookCore` (`1,836 B`), `AbciContextFull` (`1,624 B`), `AgentTracker` (`1,574 B`), `ValidatorProfile` (`1,533 B`), `SpotMeta` (`1,512 B`), `PerpAssetMeta` (`1,446 B`), `TwapState` (`1,354 B`), `ApiPosition` (`1,228 B`), `FeeScheduleFull` (`1,210 B`), `FeeTrackerFull` (`892 B`), `LatencyStats` (`883 B`), `FrontendOpenOrderA/B` (`1,711 B`), `OracleState` (`827 B`), and `ClearinghouseStateApi` (`816 B`).

### Verified Yield

- **Total matched windows**: **69** complete `.eh_frame` `.text` FDEs (**`47,107 B`**, mean **`682.7 B`/FDE**, **100.00% relocation-qualified** via `tools/byte_progress.compare` with 0 relaxations, 0 overlaps internally, with live Wave-8 `research/byte-windows.json`, or with any committed sibling packet)
- **Active matched families**: **50 / 50** curated pure Hyperliquid first-party struct families (0 third-party `alloy`/`revm`/`reth`/`ethers`/`jsonrpsee` structs, 0 ambiguous 1–2 char families, 0 `core`/`alloc`/`std`, 0 `drop_in_place`)
- **Anchor mode**: **100% `rodata`** (`69w / 47,107 B` direct PC32 `.rodata` field-name authentication)
- **Matched across 14 first-party components**:

| Component | Windows | Bytes |
|---|---:|---:|
| `exchange` | 13 | 14,603 |
| `orderbook` | 10 | 7,296 |
| `fees` | 8 | 5,351 |
| `dex-registry` | 9 | 4,015 |
| `risk` | 7 | 3,836 |
| `assets` | 7 | 3,542 |
| `abci` | 2 | 1,624 |
| `staking` | 3 | 1,533 |
| `info-api` | 2 | 1,088 |
| `consensus` | 2 | 988 |
| `foundation` | 1 | 883 |
| `vaults` | 2 | 825 |
| `node-runtime` | 2 | 801 |
| `evm` | 1 | 722 |
| **Total** | **69** | **47,107** |

## Strict Admission & Hygiene Gates

1. `#![forbid(unsafe_code)]` Rust source (`harness/src/main.rs`) built strictly offline with `--offline --locked`.
2. Harness-only CGUs (`hl_node115_serialize_wave4_census-*.rcgu.o`, excluding `.rcgu.o.rcgu.o`) and harness-only `serde_core::ser::Serialize::serialize` symbols (`SerStructFam*`); zero `core::`/`alloc::`/`std::`/third-party attribution and zero `drop_in_place`.
3. Complete `.eh_frame` `.text` FDE boundaries, `size >= 24`, `relocation_bytes * 2 <= size`, `unmasked >= 12`, and `100.00%` relocation-qualified via `tools/byte_progress.compare` (0 relaxations).
4. Exact `.rodata` field-name anchor authentication (`>= min(expected_count, 2)` distinct expected field strings per FDE).
5. Zero overlaps across `start`/`end` and `start_va`/`end_va` against Wave-8 `research/byte-windows.json` and all committed sibling packets (including Waves 1–3 `RE-001-node115-first-party-serialize-*` and Waves 1–4 `Deserialize` packets).

## Verification

```sh
(cd research/work-items/RE-001-node115-first-party-serialize-wave4-census && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-first-party-serialize-wave4-census/census.py --rebuild --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_first_party_serialize_wave4_census_115 -v
```
