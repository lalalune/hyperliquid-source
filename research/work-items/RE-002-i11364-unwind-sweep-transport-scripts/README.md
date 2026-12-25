# RE-002 #11364 / #3911 · Transport unwind sweep, build.sh packets (partial)

- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed statically, never executed.
- **Toolchain**: `rustc 1.95.0`, through each owning packet's own `build.sh`.
- **Scope**: node #115 code windows registered to component `transport` without a `dependency` tag that had no unwind
  verdict in any committed ledger (106 at 4db30b8bc9). The sweep runs the `build.sh` of the 12 owning packets in
  `PACKETS` that leave relocatable objects. No byte window and no acceptance gate changes.

## Question

Do the objects built by those packets' own scripts carry the same `.eh_frame` record and LSDA as #115 for the transport
windows whose code they reproduce?

## Method

`verify.py` loads the [first transport sweep](../RE-002-i11364-unwind-sweep-transport/README.md) and reuses its ledger,
report, recheck and controls. `--scripts` runs each listed packet's `build.sh` from the repository root with two
repository-relative scratch directories below `UNWIND_SWEEP_WORK`, ingests every ELF relocatable object left there,
binds a compiled function to a #115 window only when its code equals the window outside relocation fields, and compares
FDE (call frame program, CIE, personality) and LSDA by the `tools/unwind_compare_115.py` rules. Prior verdicts come
from every committed ledger except this packet. A bound function may come from another packet than the window's
registering one (column `build` of `results.tsv`); only code equality outside relocations decides the binding.

## Result

(`summary.json`, `results.tsv`, `harnesses.tsv`; every number below is in [offline.log](offline.log))

| Build that bound the window | Equal | Padding |
| --- | ---: | ---: |
| RE-001-node115-residual-stream-channels | 11 | 0 |
| RE-012-node115-channel-forwarder-workers | 8 | 0 |
| RE-012-node115-ip-semaphore-constructor | 7 | 1 |
| RE-012-i3911-gossip-request-polls | 5 | 0 |
| RE-001-node115-bytes-1111-b | 2 | 0 |
| RE-002-node115-config-median-user-state-readers | 2 | 0 |
| RE-012-i3911-gossip-request-inlined | 1 | 0 |
| RE-012-i3911-forward-capture | 1 | 0 |
| RE-012-i3911-alert-decoder | 0 | 1 |
| total (FDE 2,440 B, LSDA 2,745 B) | 37 | 2 |

Transport windows in the catalogue (`coverage.py` of the first sweep), best verdict over every committed ledger:

| | before | after |
| --- | ---: | ---: |
| equal | 130 | 167 |
| padding | 5 | 7 |
| no verdict | 106 | 67 |
| total | 241 | 241 |

## Observations, inferences, unknowns

- Observation: no bound row differs in call-site ranges, CFA program or personality. The two padding rows,
  `0x16eee50` and `0x477ad40`, differ only by trailing `DW_CFA_nop` bytes; their compiled CFA is kept in `records.jsonl`.
- Observation: two scripts did not build here: `RE-002-node115-tcp-traffic-order-link` (exit 1, a `src/net-utils` path
  error) and `RE-012-i3911-lz4-decoder` (exit 101, a missing file). `harnesses.tsv` keeps their error lines.
- Inference: the build settings these packets use for code identity also reproduce the unwind tables of those functions.
- Unknown: 67 transport windows stay without a verdict. Packets that only leave linked executables
  (profiled-mutex-site-constructors, lock-drop, rw-write-sampling-builder) are not ingested, because the comparator reads
  relocatable objects only; many of the rest are relocation-filled windows with no compiled body.
  This is not an identity claim for the module.

## Reproduce

    P=research/work-items/RE-002-i11364-unwind-sweep-transport-scripts
    python3 -B $P/verify.py
    CARGO_BUILD_JOBS=2 UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --scripts --report
    python3 tools/run_tests.py --only tests/test_unwind_sweep_transport_scripts_3911_115.py

`verify.py` without options rechecks the 39 rows and 6 negative controls (all rejected) against #115. The full rebuild
took about 35 minutes at two jobs.
