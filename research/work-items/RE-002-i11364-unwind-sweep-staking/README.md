# RE-002 · #11364 / #3928: Staking Unwind Sweep (`99.87%` — All Size-Matched Windows Closed)

## Target

- Artifact: Linux x86-64 `artifacts/node/115/hl-node`
- SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Compiler: `rustc 1.95.0 (59807616e 2026-04-14)` (offline, `--locked`, zero captured code execution)

## Scope & Result

Closes all **21 remaining size-matched no-verdict `staking` unwind windows** (`15 open.equal` + `6 open.padding`) and upgrades **2 existing `padding` windows** (`0x3bcb9a0`, `0x3bcc440`) to **`equal`** by offline-rebuilding their 12 owning harnesses with `rustc +1.95.0` and comparing each compiled relocatable object's `.eh_frame` FDE + `.gcc_except_table` LSDA against `#115` via `RE-002-node115-unwind-comparison`:

| Component | Before | This Sweep | After | Open Remaining |
|---|---:|---:|---:|---|
| `staking` (`#3928`) | `757/779` (`727 equal`, `30 pad`, `22` open) | `+21` closed (`15 equal`, `6 pad`) + `2` `pad -> equal` | **`778/779` (`99.87%`, `744 equal`, `34 pad`)** | `1` (`0x1f9ad20`, unequal-size `3386 vs 3352 B` diagnostic window) |

Summary totals from `summary.json`:

- `harnesses_attempted`: `12` / `harnesses_with_functions`: `12`
- `open.equal`: `15` windows (`1,196` FDE bytes, `1,852` LSDA bytes, `0` under-8 literal bytes)
- `open.padding`: `6` windows (`480` FDE bytes, `486` LSDA bytes, `0` under-8 literal bytes — exact CFA instruction + LSDA match differing only in trailing `DW_CFA_nop` alignment padding)
- `improved.equal`: `2` windows (`104` FDE bytes, `52` LSDA bytes, `0` under-8 literal bytes — upgraded `0x3bcb9a0` and `0x3bcc440` from `padding` to `equal`)

## Verification

```bash
# Offline read-only recheck against #115 + 6/6 negative controls (no compiler required):
python3 -B -O research/work-items/RE-002-i11364-unwind-sweep-staking/verify.py

# Unit test suite (read-only mtime/SHA-256 guard, MANIFEST check, 6/6 negative controls):
python3 -B -O -m unittest -v tests/test_unwind_sweep_staking_115.py tests/test_unwind_registry_115.py

# Full offline rebuild of all 12 owning harnesses (regenerates results.tsv, records.jsonl, harnesses.tsv, summary.json):
python3 -B -O research/work-items/RE-002-i11364-unwind-sweep-staking/verify.py --sweep --report
```

## Provenance & Limits

- All 23 rows are auto-discovered by `tools/unwind_registry.py` (`RE-002-i11364-unwind-sweep-*/results.tsv`) and individually verified against `#115` `.eh_frame`/`.gcc_except_table` records.
- The sole remaining open `staking` window (`0x1f9ad20`, `RE-008-staking-vote-stakes-json`) is an unequal-size diagnostic candidate (`3,386 B` compiled vs `3,352 B` in `#115`, `rsp, 0x138` vs `rsp, 0x128`) and therefore genuinely has no size-matched compiled unwind record yet.
- All 6 negative controls (altered digest, relabelled padding, prior already equal, dropped window, duplicate row, differing window claimed equal) are rejected.
