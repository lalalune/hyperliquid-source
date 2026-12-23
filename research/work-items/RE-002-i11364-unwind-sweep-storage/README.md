# RE-002 #11364 / #3910 · Storage unwind sweep (partial)

- **Component**: `storage` (issue 3910); unwind records are tracked across components in issue 11364.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` on x86-64 Linux, through the build helpers of [unwind-sweep-w1](../RE-002-i11364-unwind-sweep-w1/README.md).
- **Claim**: **partial**. 141 storage windows that had no unwind verdict in any committed ledger now have one: 134 `equal`, 7 `padding`. No byte window and no gate changes.
- **Static only**: the #115 binary is parsed and never executed. Compiled objects are never linked or run.

## Question

At registry `a2114cac76`, 259 compared storage windows (complete FDE extent) had no `equal` verdict in the
unwind ledgers of issue 11364 that `tools/unwind_registry.py` imports. Do the harnesses of the packets that own
them reproduce the #115 `.eh_frame` record and `.gcc_except_table` LSDA?

## Method

`verify.py` loads sweep-w1 `verify.py` and uses its `run_rustc_open` / `run_cargo_open` builds, with packet
discovery limited to packets that own an open storage window. The prior is the best verdict per window over every
committed ledger (`unwind_registry.import_ledgers`) except this packet. A compiled function is bound to a #115
window only when its code equals the window outside relocation fields (the `compare.py` rule); then its FDE
program and LSDA are compared with the #115 record. `--report` writes only storage windows that had no prior
verdict or get a better one.

## Result (`summary.json`, `offline.log`)

| Verdict | Windows | FDE bytes | LSDA bytes | First-party | Dependency-tagged |
| --- | ---: | ---: | ---: | ---: | ---: |
| `equal` | 134 | 9,352 | 4,961 | 37 | 97 (rust-core 50, rust-alloc 31, vendored 15, rust-std 1) |
| `padding` (equal except end-of-object `DW_CFA_nop`) | 7 | 540 | 722 | 3 (`0x26990d0`, `0x44681e0`, `0x57c42d0`) | 4 |

99 harnesses were attempted in two passes (48 standalone `.rs` and 51 Cargo crates, 56 of them yielding functions;
`harnesses.tsv`). The 40 first-party windows with a verdict cover 22,099 code bytes. The second pass points windows
that [relocations-wave4](../RE-009-i3910-storage-relocations-wave4/README.md) re-placed at the packet named as their
upstream source in its `inputs.json`, and exact-copy windows at the packet of the window their label names
(`upstream_owners` in `verify.py`); this only chooses which harnesses to build, the binding rule is unchanged.

## Observations, inferences, unknowns

- Observation: after both passes 126 storage windows still have no `equal` verdict (`offline.log`, `--open`).
  The largest owners are snapshot-drops-wave2 (12), archive-cleanup (9), a-snapshot-vectors (8),
  checkpoint-set-debug (7) and relocations-wave2 (7, placed bodies with no pinned upstream source).
- Inference: the remaining first-party windows need their own rebuild recipes (custom `rustc` flags or patched
  sources) to run through `tools/unwind_compare_115.py`. The generic sweep sets `RUSTFLAGS`, which overrides packet
  `.cargo/config` flags, so those builds do not bind. That gives no false positives, only missing bindings.
- Unknown: whole-section `.eh_frame` / `.gcc_except_table` equality for storage. This packet compares records only.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-storage
python3 -B $P/verify.py
UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --rustc-open --cargo-open --jobs 3
UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --report
python3 tools/run_tests.py --only tests/test_unwind_sweep_storage_3910_115.py
```

`verify.py` without options rechecks the 141 rows and 6 negative controls without a compiler.
