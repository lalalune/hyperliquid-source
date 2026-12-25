# RE-002 #11364 / #3911 · Transport unwind sweep (partial)

- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed statically, never executed.
- **Toolchain**: `rustc 1.95.0`, through the build helpers of [unwind-sweep-w1](../RE-002-i11364-unwind-sweep-w1/README.md).
- **Scope**: node #115 code windows registered to component `transport` without a `dependency` tag that had no equal unwind verdict in any committed ledger (160 at 1df7f88114). No byte window and no acceptance gate changes.

## Question

Do the harnesses of the packets that own those windows give the same `.eh_frame` record and LSDA as #115?

## Method

`verify.py` is a copy of [unwind-sweep-assets](../RE-002-i11364-unwind-sweep-assets/README.md) with the component
filter set to `transport`. It compiles every standalone `.rs` file and Cargo harness of an owning packet, binds a compiled
function to a #115 window only when its code equals the window outside relocation fields, then compares its FDE (call
frame program, CIE, personality) and LSDA with `tools/unwind_compare_115.py` rules. `coverage.py` counts the transport
windows of the catalogue by best verdict over all committed ledgers.

## Result

(`summary.json`, `results.tsv`; every number below is in [offline.log](offline.log))

| Group and verdict | Windows | FDE bytes | LSDA bytes |
| --- | ---: | ---: | ---: |
| open.equal (record equal) | 58 | 3,796 | 2,977 |
| open.padding (equal apart from end-of-object DW_CFA_nop) | 5 | 372 | 342 |
| total rows | 63 | 4,168 | 3,319 |

Transport windows in the catalogue (all with a complete FDE extent), best verdict over every committed ledger:

| | before | after |
| --- | ---: | ---: |
| equal | 72 | 130 |
| padding | 0 | 5 |
| no verdict | 160 | 97 |
| total | 232 | 232 |

30 standalone files (5 compiled) and 45 Cargo crates were built; 39 of the 75 harnesses bound at least one function
(`harnesses.tsv` keeps the error line of the rest). The padding records are kept in `records.jsonl`, so `verify.py`
rechecks all rows without a compiler. `tools/unwind_registry.py` imports `RE-002-i11364-unwind-sweep-*/results.tsv`,
so these verdicts count in the #11364 summary.

## Observations, inferences, unknowns

- Observation: no row differs in call-site ranges or in the CFA program. The 5 padding rows are `0x232b9b0`, `0x2b782e0`,
  `0x567bc40`, `0x5861cb0` and `0x5ab6df0`.
- Inference: padding rows say only where the function sits in its object file; their call frame programs are equal.
- Unknown: 97 transport windows stay without a verdict. Their packets build through bespoke scripts (`build.sh`, placed
  bodies, relocation replays) that the generic sweep does not run, or their harness did not bind. Many of them are
  relocation-filled windows (fp-relocations packets) with no compiled body. This is not an identity claim for the module.

## Reproduce

    P=research/work-items/RE-002-i11364-unwind-sweep-transport
    python3 -B $P/verify.py
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --rustc-open --cargo-open --jobs 2
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --report
    python3 tools/run_tests.py --only tests/test_unwind_sweep_transport_3911_115.py

`verify.py` without options rechecks the 63 rows and 6 negative controls (all rejected) against #115.
