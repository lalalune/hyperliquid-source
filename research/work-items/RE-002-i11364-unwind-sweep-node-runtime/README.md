# RE-002 #11364 / #3927 · Node-runtime unwind sweep (partial)

- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed statically, never executed.
- **Toolchain**: `rustc 1.95.0`, through the build helpers of [unwind-sweep-w1](../RE-002-i11364-unwind-sweep-w1/README.md).
- **Scope**: node #115 code windows registered to component `node-runtime` (dependency-tagged ones included) that had no equal unwind verdict in any committed ledger (388 at f0f08db722). No byte window and no acceptance gate changes.

## Question

Do the harnesses of the packets that own those windows give the same `.eh_frame` record and LSDA as #115?

## Method

`verify.py` is a copy of [unwind-sweep-transport](../RE-002-i11364-unwind-sweep-transport/README.md) with the component
filter set to `node-runtime` and dependency-tagged windows kept in scope. It compiles every standalone `.rs` file and Cargo
harness of an owning packet, binds a compiled function to a #115 window only when its code equals the window outside
relocation fields, then compares its FDE (call frame program, CIE, personality) and LSDA with `tools/unwind_compare_115.py`
rules. The prior verdict of each window is the best over every committed ledger except this packet's own `results.tsv`
(`tools/unwind_registry.import_ledgers(..., exclude=...)`, added here, so a rerun of `--report` gives the same rows).
`coverage.py` counts the node-runtime windows of the registry (`research/byte-windows.json` and its shards) by best verdict,
before and after this packet.

## Result

(`summary.json`, `results.tsv`; every number below is in [offline.log](offline.log))

| Group and verdict | Windows | FDE bytes | LSDA bytes |
| --- | ---: | ---: | ---: |
| open.equal (record equal) | 138 | 9,144 | 7,710 |
| improved.equal (was padding) | 4 | 272 | 48 |
| open.padding (equal apart from end-of-object DW_CFA_nop) | 22 | 1,676 | 1,039 |
| open.call-site-ranges (LSDA call-site table differs) | 1 | 84 | 141 |
| total rows | 165 | 11,176 | 8,938 |

Node-runtime windows in the registry (1,088, all with a complete FDE extent), best verdict over every committed ledger:

| | first-party before | after | dependency-tagged before | after |
| --- | ---: | ---: | ---: | ---: |
| equal | 504 | 618 | 192 | 220 |
| padding | 12 | 22 | 14 | 22 |
| call-site-ranges | 2 | 3 | 0 | 0 |
| no verdict | 249 | 124 | 115 | 79 |

96 standalone files (24 compiled) and 98 Cargo crates were tried; 110 of the 194 harnesses gave functions
(`harnesses.tsv` keeps the error line of the rest). The padding and call-site rows are kept in `records.jsonl`, so
`verify.py` rechecks all rows without a compiler. `tools/unwind_registry.py` imports
`RE-002-i11364-unwind-sweep-*/results.tsv`, so these verdicts count in the #11364 summary.

## Observations, inferences, unknowns

- Observation: no row differs in the CFA program. One row differs in its LSDA call-site table: `0x5a71040`
  (`node::channel::delayed` closure, RE-012-node115-channel-forwarder-inlined/probe). The 22 padding rows are
  `0x2a9fee0 0x2abf7d0 0x2bacad0 0x2ca35b0 0x4e36fb0 0x4faca70 0x4fc5780 0x4fc8640 0x4fccd50 0x51c16d0 0x51c7660
  0x5261d90 0x563df60 0x59d6520 0x5a08f80 0x5a4bb80 0x5a4c8a0 0x5a55220 0x5a55700 0x5a59fb0 0x5a5b020 0x5a70f30`.
- Inference: padding rows say only where the function sits in its object file; their call frame programs are equal.
- Unknown: 203 node-runtime windows (124 first-party) stay without a verdict. Their packets build through bespoke scripts
  (`build.sh`, placed bodies, relocation replays) that this run did not execute (`--build-sh` and `--jem-shim` exist but
  were not run), or their harness did not bind or failed to build offline. This is not an identity claim for the module.

## Reproduce

    P=research/work-items/RE-002-i11364-unwind-sweep-node-runtime
    python3 -B $P/verify.py
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --rustc-open --cargo-open --jobs 2
    UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --report
    python3 -B $P/coverage.py
    python3 tools/run_tests.py --only tests/test_unwind_sweep_node_runtime_3927_115.py

`verify.py` without options rechecks the 165 rows and 6 negative controls (all rejected) against #115.
