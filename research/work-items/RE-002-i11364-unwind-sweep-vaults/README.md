# RE-002 #11364 / #3925 · Vaults unwind sweep (partial)

- **Component**: `vaults` (issue 3925); unwind records are tracked across components in issue 11364.
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, through the build helpers of [unwind-sweep-w1](../RE-002-i11364-unwind-sweep-w1/README.md).
- **Claim**: **partial**. 14 vaults-registered windows that had no unwind verdict in any committed ledger now have one:
  10 `equal`, 4 `padding`. No byte window, no owner and no gate changes.
- **Static only**: the #115 binary is parsed and never executed. Compiled objects are never linked or run.

## Question

At main `7dd8e86318`, 63 windows registered to vaults had no `equal` verdict in the unwind ledgers that
`tools/unwind_registry.py` imports (of the 224 functions in
[the vaults inventory](../RE-001-i3925-vaults-function-inventory/README.md), 160 had `equal`, 64 had none).
Do the harnesses of the packets that own them reproduce the #115 `.eh_frame` record and LSDA?

## Method

`verify.py` is the storage sweep ([RE-002-i11364-unwind-sweep-storage](../RE-002-i11364-unwind-sweep-storage/README.md))
with the component filter set to `vaults`. A compiled function is bound to a #115 window only when its code equals
the window outside relocation fields; then its FDE program and LSDA are compared with the #115 record.

## Result (`summary.json`, `results.tsv`, `offline.log`)

| Verdict | Windows | FDE bytes | LSDA bytes | First-party vaults | Dependency-tagged |
| --- | ---: | ---: | ---: | ---: | ---: |
| `equal` | 10 | 828 | 309 | 7 | 3 (vendored-crates) |
| `padding` (equal except end-of-object `DW_CFA_nop`) | 4 | 308 | 72 | 4 | 0 |

- First-party `equal`: 0x366b350, 0x3694920, 0x44a9430, 0x44ab020, 0x44ab4a0, 0x44ac610, 0x44ad030.
- First-party `padding`: 0x366aca0, 0x44aad40, 0x44abfb0, 0x44acdc0.
- Dependency-tagged `equal`: the rmp-serde collect_seq 0x21f9730 and its copies 0x415d040, 0x2263f50 (registered
  component vaults, dependency `vendored-crates`; the inventory files them as dependency, not vaults credit).
- 16 harnesses were attempted (6 standalone `.rs`, 10 Cargo crates; `harnesses.tsv` keeps each build error).

## Observations, inferences, unknowns

- Observation: 49 vaults windows still have no verdict and 4 more have only `padding`. `--open` run after
  the builds prints 53 because it counts the cached sweep rows. The largest groups are the RE-010 placement packets
  (vec-placement 6, relationship 6, sub-writers 4, ...), which hold placed bodies or standalone `.rs` probes that
  do not compile alone (missing `serde`/`rmp_serde`/`chrono` crates, fragments; see `harnesses.tsv`).
- Inference: those need their own Cargo recipes before `tools/unwind_compare_115.py` can bind them. The generic sweep
  produces no false positives, only missing bindings.
- Unknown: whole-section `.eh_frame`/`.gcc_except_table` equality for vaults; this packet compares records only.

## Reproduce

```sh
P=research/work-items/RE-002-i11364-unwind-sweep-vaults
python3 -B $P/verify.py
UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --rustc-open --cargo-open --jobs 3
UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --report
python3 tools/run_tests.py --only tests/test_unwind_sweep_vaults_3925_115.py
```

`verify.py` without options rechecks the 14 rows and 6 negative controls without a compiler.
