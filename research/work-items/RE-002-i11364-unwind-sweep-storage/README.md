# RE-002 #11364 / #3910 · Storage unwind sweep (partial)

- **Component**: `storage` (issue 3910); unwind records are tracked across components in issue 11364.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` on x86-64 Linux, through the build helpers of [unwind-sweep-w1](../RE-002-i11364-unwind-sweep-w1/README.md).
- **Claim**: **partial**. 61 storage windows that had no unwind verdict in any committed ledger now have one: 54 `equal`, 7 `padding`. No byte window and no gate changes.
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
| `equal` | 54 | 3,664 | 2,102 | 11 | 43 (rust-core 22, rust-alloc 14, vendored 6, rust-std 1) |
| `padding` (equal except end-of-object `DW_CFA_nop`) | 7 | 436 | 227 | 1 (`0x57c42d0`) | 6 |

66 harnesses were attempted (48 standalone `.rs`, 18 Cargo crates; `harnesses.tsv`). The first-party equal
windows are `0x14ceac0` with its copies `0x3ef37b0`, `0x430a2b0`, `0x4671640`, plus `0x16961b0`, `0x3d48680`,
`0x3d4c6a0`, `0x57c4420`, `0x57c4620`, `0x57c4710` and `0x57c4870`.

## Observations, inferences, unknowns

- Observation: after the sweep 206 storage windows still have no `equal` verdict. 76 belong to
  [relocations-wave4](../RE-009-i3910-storage-relocations-wave4/README.md), 15 to wave2 and 27 to
  exact-copy registration. Those packets hold placed bodies, not compilable harnesses, so this sweep cannot bind them.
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

`verify.py` without options rechecks the 61 rows and 6 negative controls without a compiler.
