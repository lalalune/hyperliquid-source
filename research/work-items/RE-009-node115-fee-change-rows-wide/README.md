# RE-009 · Second parallel fee change helper (0x5b3cdf0)

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: which source gives the rayon helper 0x5b3cdf0, the
second copy of the fee change helper 0x5b359e0 matched in RE-009-i3923-abci-dec24-fee-change-rows?

## Result

| Range | Raw equal | Equal outside relocations | Fields |
| --- | ---: | ---: | ---: |
| 0x5b3cdf0..0x5b3d386 | 1361/1430 | 1346/1346 | 21 |

Relocation-qualified, not raw-equal. The exception table is equal too. Tagged `vendored-crates` (rayon 1.10.0
`bridge_producer_consumer::helper` with an inlined closure), component `fees` as for the first copy: no first-party credit.

## Observations

- 0x5b3cdf0 and 0x5b359e0 are both 1430 bytes and equal once call and RIP-relative displacements are masked
  (314/314 instructions).
- They differ in two callees: the closure calls 0x54c4510 (registered as fee updates of a user, wider exchange state)
  instead of 0x54c2af0, and the split job goes through `in_worker` 0x59eec50 instead of 0x59ef310. Both are
  separate registered windows with their own bodies, so the copy registration job did not take this extent.
- The other 19 fields reach the same functions as in the first copy (drops 0x5b12d90 / 0x562afb0 / 0x567a600,
  `grow_one` 0x5962540, jemalloc, panics).
- Direct callers include 0x5b332f2 (inside the ReassessFees collect 0x5b33240), the mirror of the callers of 0x5b359e0.

## Build

The probe is the first packet's probe with the closure state type changed to a different struct (`State(u64, u64)`,
passed by reference only) and the external callee renamed (`user_changes_wide`). That is a separate monomorphisation,
as in the node. Its compiled body is byte-identical to the first packet's `bodies.bin` (same SHA-256): only the
relocation symbols differ. `verify.py` maps the callee and `in_worker` to 0x54c4510 / 0x59eec50 and checks every
field against the registry. The first packet's settings (unit count, `ballast` modules, `then_some` form) are reused
unchanged; they say nothing new about the original.

## Inference and limits

- Names are ours. The state and change contents are stand-ins; the state type only has to differ from the first copy.
- Why the node has two copies (two state types, or two crate copies) is not established here.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-node115-fee-change-rows-wide/verify.py --self-test --rebuild
    python3 -m unittest tests/test_fees_change_rows_wide_115.py

`--self-test` requires 14 corruption controls to fail for the stated reason, including the first copy's start
(rejected at the callee destination). Output: [offline.log](offline.log).
