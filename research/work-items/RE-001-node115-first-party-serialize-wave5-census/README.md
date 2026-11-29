# RE-001: Node #115 First-Party `serde::Serialize` Wave 5 (`K3E` PrettyFormatter + `rmp_serde` `R2`/`R2S` Core-Engine Structs) ThinLTO Census

- **Task**: `RE-001` (first-party compiled-byte reconstruction)
- **Target**: `artifacts/node/115/hl-node` (Linux x86-64 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.229"`, `serde_json = "=1.0.140"`, `rmp-serde = "=1.3.0"`
- **Consolidation prefix**: `node115-fp-ser5-*`

## Summary

Wave 5 extends the Wave 1–4 `CollectStrTrigger` + `pin_ser` + `K1`/`K2`/`K2S`/`K3` framework with two compiler-verified codegen mechanisms in a dual-binary locked harness (`harness/src/main.rs` and `harness/src/rmp.rs`):

1. **`K3E` (`k3_end(core::hint::black_box(st))`)**: models `PrettyFormatter` by-value `Compound::end(self)` stack-slot lowering (`movups`/`movaps` + outlined `end`) alongside a mixed-layout `Vec<u64>` trigger so `RawVecInner::do_reserve_and_handle` retains its 5-argument `(ptr, len, additional, size, align)` ABI. This unlocks **19 pure Hyperliquid core-engine `serde_json` struct families** (`25w / 18,655 B`) including `Clearinghouse` (`1,282 B`), `HyperEvmA/B/C` (`3w / 3,468 B`), `ExchangeCompact` (`1,173 B`), `ExchangeUserLimitsCompact` (`991 B`), `Bridge2` (`922 B`), `QuorumTracker` (`4w / 2,012 B`), `OracleTracker` (`2w / 1,480 B`), `SpotQuoteTracker` + `SpotQuoteTrackerCompact` (`3w / 1,705 B`), `EpochStates` (`2w / 1,060 B`), `FundingTrackerA/B` (`2w / 1,259 B`), `SpotMetaCompact` (`771 B`), `FeeTrackerCompact` (`758 B`), `EvmTransferWeiUser` (`748 B`), `LatencyJailConfig` (`661 B`), and `AgentTrackerCompact` (`365 B`).
2. **Non-argument-promoted `rmp_serde` `R2`/`R2S` (`harness/src/rmp.rs`)**: prevents LLVM `argpromotion` on 1-byte placeholder fields via `core::hint::black_box((self as *const Self) as usize) == 0` under `#![forbid(unsafe_code)]`, paired with dynamic `Vec<u64>` / `BTreeMap<u64, u64>` triggers in an isolated binary to keep `rmp_serde::encode::write_map_len`/`write_array_len` out-of-line. This unlocks **4 pure Hyperliquid `rmp_serde` struct families** (`8w / 3,295 B`): `AgentTrackerRmp` (`2w / 1,010 B`), `SpotQuoteTrackerRmp` (`2w / 1,010 B`), `SubAccountTrackerRmp` (`3w / 903 B`), and `EvmDbHashRmp` (`1w / 372 B`).

### Verified Yield

- **Total matched windows**: **33** complete `.eh_frame` `.text` FDEs (**`21,950 B`**, mean **`665.2 B`/FDE**, **100.00% relocation-qualified** via `tools/byte_progress.compare` with 0 relaxations, 0 overlaps internally, with live Wave-9 `research/byte-windows.json`, or with any committed sibling packet)
- **Active matched families**: **23 / 23** curated pure Hyperliquid first-party struct families (0 third-party `alloy`/`revm`/`reth`/`ethers`/`jsonrpsee` structs, 0 ambiguous 1–2 char families, 0 `core`/`alloc`/`std`, 0 `drop_in_place`)
- **Anchor mode**: **100% `rodata`** (`33w / 21,950 B` direct PC32 `.rodata` field-name authentication)
- **Matched across 10 first-party components**:

| Component | Windows | Bytes |
|---|---:|---:|
| `evm` | 5 | 4,588 |
| `risk` | 5 | 4,021 |
| `exchange` | 5 | 3,539 |
| `assets` | 6 | 3,486 |
| `consensus` | 4 | 2,012 |
| `staking` | 2 | 1,060 |
| `bridge` | 1 | 922 |
| `vaults` | 3 | 903 |
| `fees` | 1 | 758 |
| `node-runtime` | 1 | 661 |
| **Total** | **33** | **21,950** |

## Strict Admission & Hygiene Gates

1. `#![forbid(unsafe_code)]` Rust sources (`harness/src/main.rs` and `harness/src/rmp.rs`) built strictly offline with `--offline --locked`.
2. Harness-only CGUs (`hl_node115_serialize_wave5_{census,rmp}-*.rcgu.o`, excluding `.rcgu.o.rcgu.o`) and harness-only `serde_core::ser::Serialize::serialize` symbols (`SerStructFam*`); zero `core::`/`alloc::`/`std::`/third-party attribution and zero `drop_in_place`.
3. Complete `.eh_frame` `.text` FDE boundaries, `size >= 24`, `relocation_bytes * 2 <= size`, `unmasked >= 12`, and `100.00%` relocation-qualified via `tools/byte_progress.compare` (0 relaxations).
4. Exact `.rodata` field-name anchor authentication (`>= min(expected_count, 2)` distinct expected field strings per FDE).
5. Zero overlaps across `start`/`end` and `start_va`/`end_va` against Wave-9 `research/byte-windows.json` and all committed sibling packets (including Waves 1–4 `RE-001-node115-first-party-serialize-*` and all `Deserialize` / dependency packets).

## Verification

```sh
(cd research/work-items/RE-001-node115-first-party-serialize-wave5-census && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-first-party-serialize-wave5-census/census.py --rebuild --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_first_party_serialize_wave5_census_115 -v
```
