# RE-002 #11364 · Bulk unwind comparison supplement (Slice 2)

- **Component ID**: unwind records across components (delivery area 4 of #3929, issue #11364)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2) on x86-64 Ubuntu 24.04
- **Claim status**: observation (full unwind verdicts for 257 compared single-FDE windows derived directly from compiled ELF objects via `tools/unwind_compare_115.py` and `RE-002-node115-unwind-comparison/compare.py`)
- **Scope**: supplement to `RE-002-node115-unwind-comparison` (106,143 windows), `RE-002-i11364-build-variants` (4,866 windows), and `RE-002-i11364-unwind-sweep-w1` (6,107 windows). None of the prior ledgers are modified; this packet records every compared single-FDE window not yet covered by any prior ledger, plus every window whose verdict improves to `equal`.
- **Static only**: the captured #115 binary is parsed, never executed; compiled harnesses and crates are never linked or run. No byte window or acceptance gate changes.

## Result (2,951 harnesses/files attempted, 694 compiled with functions)

| Group & verdict | Windows | FDE bytes | Exception table bytes | Under-8 literal bytes |
| --- | ---: | ---: | ---: | ---: |
| `open.equal` (newly compared, full record equal) | **228** | 12,548 | 4,369 | 45 |
| `improved.equal` (upgraded from prior non-equal to `equal`) | **1** | 76 | 0 | 0 |
| `open.padding` (equal except 4-byte end-of-object `DW_CFA_nop`) | 27 | 1,676 | 825 | 0 |
| `open.cfa-and-table` (code equal, CFA/LSDA differ) | 1 | 60 | 29 | 0 |
| **Total rows in `results.tsv`** | **257** | **14,360** | **5,223** | **45** |

Every non-equal compiled record (`27 open.padding`, `1 open.cfa-and-table`) is retained in `records.jsonl` for zero-compiler offline verification. `tools/unwind_registry.py` automatically imports `results.tsv`.

## Reproduce & verify (offline, zero compiler required)

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-w2
python3 -B "$P/verify.py"
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest -v tests/test_unwind_sweep_w2_11364.py tests/test_unwind_registry_115.py
```

Raw verification output (including all 7 rejected negative controls) is pinned in `offline.log`.
