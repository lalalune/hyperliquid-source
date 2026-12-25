# RE-002 #11364 · Unwind Comparison Supplement (Slice 2: Untried Standalone `.rs`, Cargo, and `build.sh` Sweeps)

- **Component ID**: unwind records across components (delivery area 4 of #3929, issue #11364)
- **Target**: Linux x86-64 `hl-node` #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2) on Linux x86-64
- **Claim status**: observation (full FDE + CIE + personality + LSDA comparisons derived directly from compiled ELF objects via `tools/unwind_compare_115.py` and `RE-002-node115-unwind-comparison/compare.py`)
- **Scope**: supplement covering untried standalone `.rs` probes, Cargo crates, and `build.sh`/README command harnesses whose compared `#115` single-FDE windows had no prior verdict in `tools/unwind_registry.py` (or improved an earlier verdict). Automatically imported by `tools/unwind_registry.py`.
- **Static only**: the captured `#115` binary is parsed statically, never executed; compiled harnesses are never run.

## Result

- **Builds attempted**: `2544` (`562` produced compiled functions)
- **Rows in `results.tsv`**: **`94`** (`88` `equal`, `7,644` FDE B, `4,956` LSDA B)

| Group & verdict | Windows | FDE bytes | Exception table bytes | Under-8 literal bytes |
| --- | ---: | ---: | ---: | ---: |
| `open.equal` | 88 | 7,268 | 4,731 | 1 |
| `open.padding` | 6 | 376 | 225 | 0 |

## Reproduce & Verify (offline, zero compiler required)

```sh
python3 research/work-items/RE-002-i11364-unwind-sweep-slice2-bsh/verify.py
python3 -m unittest tests.test_unwind_sweep_slice2_bsh_11364
```
