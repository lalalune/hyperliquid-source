# RE-009 #3923 · the third batch runner and the parallel code under all three

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: does the engine 0x2d23610 run its batches with the same source as the two copies of
`apply_block`, and what is the rayon code under those runners?

## Result

Yes. [run.rs](../RE-009-node115-abci-batch-runner/probe/run.rs), committed for the first two runners
and used here unchanged, also compiles to the third one. 45 complete FDE bodies, 13,967 bytes, are
relocation-qualified with every relocation field bound. All are new windows. **Only the runner
0x22ed710 (495 bytes) is first-party code.** The other 44 are the core, alloc and rayon code that it
and the first two runners instantiate. They carry a `dependency` tag. No gate changes.

| Part | #115 bodies | Bytes |
| --- | --- | ---: |
| third batch runner | 0x22ed710 | 495 |
| its collects and vector iterators | 0x231b820 0x231b9c0 0x27872c0 0x28235c0 0x28260e0 0x2828f90 | 1,890 |
| its collect guards and element drops | 0x2304b30 0x2308370 0x2777f90 0x277e160 | 695 |
| rayon: collect, drive, drains, reducers, folder, zip | 0x2ccdbf0 0x2a03eb0 and 8 more | 3,542 |
| rayon: cross-registry call and job drops | 0x295d2e0 0x29e4650 and 8 more | 2,627 |
| the same layers under the first two runners, and a shared sort helper | 14 bodies from 0x4e64050 to 0x5adfb30 | 4,718 |

[compiled.json](compiled.json) lists each body with its symbol, callers and destinations.

## Recovered semantics of 0x22ed710

```rust
let start = Instant::now();                       // not used afterwards
let this = &*self;
let prepared: Vec<_> = groups.into_par_iter().map(|g| prepare(this, g)).collect();
let mut refused = BTreeSet::new();
prepared.into_iter().map(|(batch, rows)| { .. }).collect()
```

- It takes the checked batches by value, prepares them in parallel with a shared engine reference,
  and then runs them in order on one thread. The result is one `Vec<Outcome>` per batch.
- It has no histogram call, like the first copy 0x5486610 and unlike the second copy 0x54864a0.
- It differs from the first copy in inlining only: the in-place collect is part of the runner here.
  `RE-017-abci-keyed-result-115` read the empty map and the calls from the disassembly. The source
  shape, the element types and the parallel first pass are established here.

## Ownership

A reverse walk over calls, GOT slots and code addresses reaches only the three runners from each of
the 45 bodies. It covers the code at 0x2200000..0x2e80000, 0x4e00000..0x5000000 and
0x5400000..0x5c00000, not all of .text. Ten more bodies matched the same build but are reached from elsewhere or could not be
placed. They are left out.

## Copies without credit

- Nine more bodies (3,738 bytes, `other_copies`) equal a body listed here outside the relocation
  fields, but call other copies of the callees. One source body takes credit for one set of
  destinations only, so they are compared and not registered.
- Five bodies (916 bytes, `already_registered`) have windows in other packets.

## Inferences and unknowns

- The per-batch body 0x2706500 (839 bytes), the per-action body 0x2705280 (1,632), the partition
  0x22ee150 (2,308) and the helpers 0x29fa980, 0x29fb9e0 and 0x231f720 are open. Calls to them are
  bound by symbol only. `callee_body_equal` is false for these and for stand-in drops.
- What ends up inlined depends on how the crate is split into units. Eight splits are used. The
  functions in `filN` modules have no meaning and only move those borders. They are not #115 code.
- All names are inferred. Field meanings are those of the earlier packet.
- rayon locations are compared from the crate name on, because #115 vendors in another directory.
- LSDA and unwind metadata are not compared.

## Evidence

- Change types: non-ui
- Proof of change: 45 bodies with no earlier window, compared in [compiled.json](compiled.json).
- Test results: [test_abci_batch_runner_parallel_115.py](../../../tests/test_abci_batch_runner_parallel_115.py)
- Runtime logs: [offline.log](offline.log), rustc 1.95.0, rayon 1.10.0 and rayon-core 1.12.1. No
  captured code was run.
- Controls, all rejected: no start time, refused users in a vector, first pass on one thread, success
  tag one lower, and a sixteen-byte index.

## Reproduce from repository root

```bash
python3 -B research/work-items/RE-009-node115-abci-batch-runner-parallel/record.py --out work/batch-runner-parallel
python3 -B -m unittest tests/test_abci_batch_runner_parallel_115.py
(cd research/work-items/RE-009-node115-abci-batch-runner-parallel && sha256sum -c MANIFEST.sha256)
```
