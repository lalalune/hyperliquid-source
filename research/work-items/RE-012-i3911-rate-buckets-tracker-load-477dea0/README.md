# RE-012-i3911-rate-buckets-tracker-load-477dea0

Clean-room reconstruction of Linux x86-64 **hl-node #115**
`FileModTimeTracker<Multiplier>::load_or_default` at **`0x477dea0..0x477e298`**
(`1,016 B`, component `transport`, Refs `#3911`, direct callee of `RateBuckets::ip`
at `0x4784130`).

## Target Authority

- **Artifact:** `artifacts/node/115/hl-node` (`105,896,032` bytes)
- **SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Compiler:** `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2), `--release --offline --locked`, `lto = "thin"`, `overflow-checks = true`, `codegen-units = 16`, empty `CARGO_HOME` (100% repo-vendored crates, `#![forbid(unsafe_code)]`).

## Result Summary

| Metric | Value |
| --- | --- |
| Window ID | `node115-fp-transport-rate-buckets-tracker-load-477dea0` |
| Extent | `0x477dea0..0x477e298` (`1,016 / 1,016 B`) |
| Raw-equal bytes (`.o` vs `#115`) | **`862 / 1,016 B` (`84.84%`)**, **`0` non-relocation differences** |
| ELF-extracted relocations | `40` (`width: 4`, integer `kind` & `addend`) |
| `byte_progress.compare` | `relocation_qualified = true`, `non_relocation_difference_offsets = []` |
| Unwind FDE + LSDA (`unwind_compare_115`) | **`cause = equal`**, `differences = []` |
| `bodies.bin` SHA-256 | `90d032616113ce8dc1fdcbf45b2e87b9fb0c6bcaa792e16ef9812399441ab545` |
| Live registry overlaps | `0` |

## Observed Semantics (`0x477dea0..0x477e298`)

- Closes the final uncovered `FileModTimeTracker<T>::load_or_default` instance
  referencing `0x43dc01` (`"could not load file, using default value"`) in `#115`.
- Called directly by `RateBuckets::ip` (`0x4784130`) with `TrackedPath { path, create: true }`
  for `ip_rate_limiter_alert_config.json`, defaulting `Multiplier { bucket_limit_mult_threshold: 100 }` (`0x64`)
  and `Cadence::new(5.0)` (`0x4014000000000000`).
- Calls matched transport reader `0x47735e0` (`read_from_file`) and matched transport
  writer `0x4773b90` (`write_to_file`).

## Controls & Verification

- **Deterministic double-build (empty `CARGO_HOME`):** bit-identical `1,016 B` body (`90d03261...`).
- **Rust unit tests (`cargo +1.95.0 test --release --offline --locked`):** `2/2` PASS
  (`tracker_layout_matches_node115_0x477dea0`, `creates_missing_default_and_loads_existing_json`).
- **Compiled source negative controls (`2/2` rejected):**
  - `ctl_wrong_default_101` (`101` instead of `100`): rejected (`3` non-reloc byte diffs).
  - `ctl_wrong_cadence_10s` (`10.0` instead of `5.0`): rejected (`1` non-reloc byte diff).
- **Binary single-byte mutation controls:** `8/8` rejected by `byte_progress.compare`.

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-012-i3911-rate-buckets-tracker-load-477dea0/verify.py
PYTHONDONTWRITEBYTECODE=1 python3 -B -O research/work-items/RE-012-i3911-rate-buckets-tracker-load-477dea0/verify.py --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -B -O -m unittest -v tests/test_transport_i3911_rate_buckets_tracker_load_477dea0_115.py
```
