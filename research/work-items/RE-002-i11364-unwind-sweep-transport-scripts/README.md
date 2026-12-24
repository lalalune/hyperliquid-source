# RE-002 #11364 / #3911 · Transport unwind sweep, build.sh packets (partial)

- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Parsed statically, never executed.
- **Toolchain**: `rustc 1.95.0`, through each owning packet's own `build.sh`.
- **Scope**: node #115 code windows registered to component `transport` without a `dependency` tag that had no unwind
  verdict in any committed ledger (105 at f0f08db722), limited to the two owning packets with the most such windows that
  build through `build.sh`. No byte window and no acceptance gate changes.

## Question

Do the objects built by [residual-stream-channels](../RE-001-node115-residual-stream-channels/README.md) and
[channel-forwarder-workers](../RE-012-node115-channel-forwarder-workers/README.md) carry the same `.eh_frame` record and
LSDA as #115 for the transport windows they own?

## Method

`verify.py` loads the [first transport sweep](../RE-002-i11364-unwind-sweep-transport/README.md) and reuses its ledger,
report, recheck and controls. `--scripts` runs each listed packet's `build.sh` into a scratch directory
(`UNWIND_SWEEP_WORK`), ingests every ELF relocatable object left there, binds a compiled function to a #115 window only
when its code equals the window outside relocation fields, and compares FDE (call frame program, CIE, personality) and
LSDA by the `tools/unwind_compare_115.py` rules. Prior verdicts come from every committed ledger except this packet.

## Result

(`summary.json`, `results.tsv`; every number below is in [offline.log](offline.log))

| Owning packet | Windows | Verdict |
| --- | ---: | --- |
| RE-001-node115-residual-stream-channels | 11 | equal |
| RE-012-node115-channel-forwarder-workers | 8 | equal |
| total | 19 (FDE 1,024 B, LSDA 867 B) | equal |

Transport windows in the catalogue (`coverage.py` of the first sweep), best verdict over every committed ledger:

| | before | after |
| --- | ---: | ---: |
| equal | 130 | 149 |
| padding | 5 | 5 |
| no verdict | 105 | 86 |
| total | 240 | 240 |

## Observations, inferences, unknowns

- Observation: all 19 bound windows are equal; none differs in call-site ranges, CFA program or personality.
  The 11 metered-channel constructors share two records (`d2fe4a25f2adf9d8` for seven, `64f4a0646c453447` for four);
  the 8 forwarder windows share one (`db4718ecdfccef61`).
- Inference: the build settings these packets use for code identity also reproduce the unwind tables of those functions.
- Unknown: 86 transport windows stay without a verdict. About a dozen more owning packets build through `build.sh`
  (gossip polls, lock and alert packets); many of the rest are relocation-filled windows with no compiled body.
  This is not an identity claim for the module.

## Reproduce

    P=research/work-items/RE-002-i11364-unwind-sweep-transport-scripts
    python3 -B $P/verify.py
    CARGO_BUILD_JOBS=2 UNWIND_SWEEP_WORK=/path/to/scratch python3 -B $P/verify.py --scripts --report
    python3 tools/run_tests.py --only tests/test_unwind_sweep_transport_scripts_3911_115.py

`verify.py` without options rechecks the 19 rows and 5 negative controls (all rejected) against #115.
