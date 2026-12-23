# RE-002 #11364 · Bulk unwind comparison supplement (Slice 1)

- **Component ID**: unwind records across components (delivery area 4 of #3929, issue #11364)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` (LLVM 22.1.2) and `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0` on x86-64 Ubuntu 24.04
- **Claim status**: observation (full unwind verdicts for 6,107 compared single-FDE windows derived directly from compiled ELF objects via `tools/unwind_compare_115.py` and `RE-002-node115-unwind-comparison/compare.py`)
- **Scope**: supplement to [RE-002-node115-unwind-comparison](../RE-002-node115-unwind-comparison/README.md) (106,143 windows) and [RE-002-i11364-build-variants](../RE-002-i11364-build-variants/README.md) (4,866 windows). Neither prior ledger is modified; this packet records every compared single-FDE window that neither prior ledger covers, plus every window whose verdict improves over the combined prior ledgers (e.g., `padding` or `call-site-ranges` upgraded to `equal`).
- **Static only**: the captured #115 binary is parsed, never executed; compiled harnesses and crates are never linked or run. No byte window or acceptance gate changes.

## Question

After `RE-002-node115-unwind-comparison` and `RE-002-i11364-build-variants`, thousands of newly registered compared single-FDE windows, standalone `.rs` probes, `src/` crates, and previously unbuilt `Cargo.toml` harnesses still lacked an unwind record comparison. Do those windows match node #115 `.eh_frame` FDEs, CIEs, personality routines, and `.gcc_except_table` LSDAs when compiled with `rustc 1.95.0` on Linux x86-64?

## Result (3,042 harnesses/crates attempted: 2,542 standalone `.rs`, 389 `src/` crates, 111 top open `Cargo.toml` harnesses)

| Group & verdict | Windows | FDE bytes | Exception table bytes | Under-8 literal bytes |
| --- | ---: | ---: | ---: | ---: |
| `open.equal` (newly compared, full record equal) | **5,860** | 399,348 | 148,234 | 128 |
| `improved.equal` (upgraded from prior `padding` / `call-site-ranges`) | **162** | 5,120 | 1,017 | 0 |
| `open.padding` (equal except 4-byte end-of-object `DW_CFA_nop`) | 79 | 5,024 | 943 | 1 |
| `open.call-site-ranges` (code equal, LSDA call-site split differs) | 5 | 480 | 205 | 0 |
| `open.cfa-and-table` (code equal, CFA/LSDA differ) | 1 | 84 | 15 | 0 |
| **Total rows in `results.tsv`** | **6,107** | **410,056** | **150,414** | **129** |

Every non-equal compiled record (`79 open.padding`, `5 open.call-site-ranges`, `1 open.cfa-and-table`) is retained in `records.jsonl` for zero-compiler offline verification. Notice also that `improved.equal` upgrades **162** previously `padding` / `call-site-ranges` rows from the prior ledgers to full `equal` (more than halving the prior `padding` residual).

## Controls & limitations

- 58 of these windows (55 open, 3 improved) were later also matched by RE-002-i11364-build-variants, each with the same target record. They stay listed here; `verify.py` accepts such a row only when both ledgers name the same record and the prior is still the bulk ledger's verdict. Do not add the two ledgers' window counts without removing this overlap.
- Seven built-in negative controls in `verify.py` (all rejected in `offline.log` and `tests/test_unwind_sweep_w1_11364.py`): altering an equal record digest, relabelling an equal window as `padding`, inventing a prior verdict, dropping an equal row, duplicating a row, claiming a differing window is equal, and mutating a retained `padding` CFA program.
- **Limitation**: binding is by relocation-qualified code equality (`compare.py`), not call-target identity; 128 of the 5,860 `open.equal` rows have fewer than 8 code bytes outside relocation fields (`under_8_literal_bytes`). Remaining open compared windows belong to smaller unbuilt harnesses, build-variant crates, and reference-placement packets and can be swept incrementally with `--cargo-open`.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-w1
python3 -B "$P/verify.py"                                                          # recheck 6,107 rows & 7 controls (no compiler)
python3 -B "$P/verify.py" --rustc-open --jobs 4                                    # standalone .rs probes in open packets
python3 -B "$P/verify.py" --src-crates --cargo-open --min-open 15 --max-crates 80 --jobs 4 --report
python3 -B -m unittest tests.test_unwind_sweep_w1_11364 -v
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
