# RE-002 #11364 / #3910 · Storage unwind sweep (partial)

- **Component**: `storage` (issue 3910); unwind records are tracked across components in issue 11364.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)` on x86-64 Linux, through the build helpers of [unwind-sweep-w1](../RE-002-i11364-unwind-sweep-w1/README.md).
- **Claim**: **partial**. 230 storage windows get a better unwind verdict than any committed ledger gives: 215 `equal` (8 of them upgraded from `padding`), 15 `padding`. No byte window and no gate changes.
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
| `equal` (207 open, 8 improved) | 215 | 16,296 | 9,069 | 69 | 146 (rust-core 79, rust-alloc 35, vendored 31, rust-std 1) |
| `padding` (equal except end-of-object `DW_CFA_nop`) | 15 | 1,148 | 1,210 | 9 | 6 |

145 harness runs were recorded in four passes (`harnesses.tsv`): 48 standalone `.rs`, 51 Cargo crates,
44 packet `build.sh` runs (32 scripts; 7 retried, then 5 retried with the arguments their README uses) and
2 `jem_shim` recipes. The 78 first-party windows with a verdict cover 65,011 code bytes; the 9 first-party `padding` windows are `0x26990d0`, `0x38dc850`, `0x3916360`, `0x3916520`,
`0x3d4acf0`, `0x3d4b410`, `0x44681e0`, `0x57c42d0` and `0x5b57860`.

- Pass 2 points windows that [relocations-wave4](../RE-009-i3910-storage-relocations-wave4/README.md) re-placed at the
  packet named as their upstream source in its `inputs.json`, and exact-copy windows at the packet of the window their
  label names (`upstream_owners`). This only chooses which harnesses to build; the binding rule is unchanged.
- Pass 3 (`--build-sh`) runs each open packet build script with a fresh output path under `work/` (a directory, or a
  suffix when the script builds the path itself), ingests every ELF `*.o` left in the new folders, and removes them.
  A first run stopped at script 12 when the shared disk filled (`ENOSPC` while saving the ledger); the rerun built the
  20 scripts not yet in the saved ledger.
- Pass 3 found that the `build.sh` of [checkpoint-folds](../RE-009-i3910-checkpoint-folds/README.md) and
  [checkpoint-consumers](../RE-009-i3910-checkpoint-consumers/README.md) no longer ran: they pinned an older
  `src/node115-db/checkpoint-hash/Cargo.lock`. With the pin updated, both rebuilds bind all of their 6 windows by
  code equality, and their unwind records are equal.
- Pass 4 (`--jem-shim`) rebuilds [snapshot-drops-wave2](../RE-009-i3910-storage-snapshot-drops-wave2/README.md) and
  [key-builders-wave1](../RE-009-i3910-storage-key-builders-wave1/README.md), whose `rebuild.py` removes its build
  folder, with the two `rustc` commands it records (crate name and codegen units read from the script).
- home-scan and owned-open take fixed arguments instead of an output path; `INVOCATIONS` runs them as their
  READMEs do (`a scan`, `a exact`; `a`).
- `committed_prior` takes the prior from this packet's own `results.tsv` where this packet already holds the best
  record, because `import_ledgers` keeps only one record per window.

## Observations, inferences, unknowns

- Observation: after four passes 47 storage windows still have no `equal` verdict (`offline.log`, `--open`).
  relocations-wave2 holds 7 (placed bodies with no pinned upstream source); no other packet holds more than 3.
  Three scripts still fail here: archive-number (exit 1, no message), point-output (needs the outputs of
  point-task under fixed `work/` paths) and slot-tree (needs a crate missing from the offline registry).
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

`verify.py` without options rechecks the 230 rows and 6 negative controls without a compiler.
