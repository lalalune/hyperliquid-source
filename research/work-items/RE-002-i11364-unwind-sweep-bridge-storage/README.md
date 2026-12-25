# RE-002 · #11364 / #3917 / #3910: Bridge & Storage Unwind Sweep (`100.0%` Closure)

## Target

- Artifact: Linux x86-64 `artifacts/node/115/hl-node`
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (offline, `--locked`, zero captured code execution)

## Scope & Result

Closes all **28 remaining no-verdict unwind windows** across `bridge` (`27/27`) and `storage` (`1/1`) by offline-rebuilding their 22 owning harnesses with `rustc +1.95.0` and comparing each compiled relocatable object's `.eh_frame` FDE + `.gcc_except_table` LSDA against `#115` via `RE-002-node115-unwind-comparison`:

| Component | Before | This Sweep | After | Status |
|---|---:|---:|---:|---|
| `storage` (`#3910`) | `600/601` (`1` open) | `+1` (`open.equal`, `0x2a978d0`) | **`601/601` (`100.00%`, all `equal`)** | `0` open |
| `bridge` (`#3917`) | `472/499` (`27` open) | `+27` (`21` `open.equal` + `6` `open.padding`) | **`499/499` (`100.00%`, `493 equal`, `6 padding`)** | `0` open |
| **Total** | `28` open | **`28` closed (`22 equal`, `6 padding`)** | **`1,100/1,100` (`100.00%`)** | **`0` open** |

Summary totals from `summary.json`:

- `harnesses_attempted`: `22` / `harnesses_with_functions`: `22`
- `open.equal`: `22` windows (`1,584` FDE bytes, `644` LSDA bytes, `0` under-8 literal bytes)
- `open.padding`: `6` windows (`588` FDE bytes, `353` LSDA bytes, `0` under-8 literal bytes — exact CFA instruction + LSDA match differing only in trailing `DW_CFA_nop` alignment padding on `cdylib`/`rlib` objects)

Together with `constants`, `serialization`, `vaults`, and `transport`, **6 entire first-party components** now hold `100.00%` `#115` unwind coverage (`0` open windows).

## Verification

```bash
# Offline read-only recheck against #115 + 6/6 negative controls (no compiler required):
python3 -B -O research/work-items/RE-002-i11364-unwind-sweep-bridge-storage/verify.py

# Unit test suite (read-only mtime/SHA-256 guard, MANIFEST check, 6/6 negative controls):
python3 -B -O -m unittest -v tests/test_unwind_sweep_bridge_storage_115.py tests/test_unwind_registry_115.py

# Full offline rebuild of all 22 owning harnesses (regenerates results.tsv, records.jsonl, harnesses.tsv, summary.json):
python3 -B -O research/work-items/RE-002-i11364-unwind-sweep-bridge-storage/verify.py --sweep --report
```

## Provenance & Limits

- All 28 rows are auto-discovered by `tools/unwind_registry.py` (`RE-002-i11364-unwind-sweep-*/results.tsv`) and individually verified against `#115` `.eh_frame`/`.gcc_except_table` records.
- `6` `bridge` windows (`0x155ca60`, `0x368a570`, `0x3b2c7e0`, `0x44d6680`, `0x44d69f0`, `0x44d7210`) match at `padding` (exact CFA operations and LSDA, trailing `DW_CFA_nop` padding difference only). Upgrading those `6` from `padding` to `equal` remains optional follow-up work.
- All 6 negative controls (corrupted FDE byte, corrupted LSDA byte, wrong target SHA-256, truncated record, duplicate window, dropped window) are rejected.
