# RE-002 #11389 · rayon collect jobs taken from part vendored-crates-20 (worker vendored-crates-p04)

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
Question: which job layout do the uncompared rayon-core `StackJob::execute` functions at 0x5663700, 0x56670d0 and 0x566c6c0 have?

## Observations

- The three functions are 836 bytes each and identical outside relocation fields. Each takes the job closure
  from offset 0 (end and start references, splitter reference, a two-word producer, a three-word consumer at +0x28),
  calls the collect `bridge_producer_consumer::helper` with `len - mid` (checked) and `migrated = 1`, and stores
  `JobResult::Ok` of a three-word `CollectResult` at +0x40.
- Dropping the previous `JobResult::Ok` walks 136-byte elements; each holds a vector of 144-byte items at +0x18,
  and each item a `String` at +0x20. The latch is a `SpinLatch` (registry reference +0x60, state +0x68, worker
  index +0x70, cross flag +0x78).

## Result

`src/jobs.rs` is an independent program over rayon 1.10.0 and rayon-core 1.12.1 (the crates and lockfile of the
part 13 rayon packet). Its function `x136d` is `Vec::into_par_iter().map(..).collect::<Vec<X136>>()` with
`repr(C)` stand-ins X136 (136 bytes, `Vec<Y144>` at +0x18) and Y144 (144 bytes, `String` at +0x20).
The census (`census.py`, the part 13 program run on this directory) built it twice at 16 and 4 codegen units. The two
builds agree. The selection is in [census.json](census.json): 3 complete FDEs, 2,508 bytes, 2,340 raw-equal, one compiled
shape, all from the 4-unit build, equal to the target outside their relocation fields.

## Limits

- The element types and closures are stand-ins. A match fixes sizes, field offsets and drop shape, not the node types or
  which node code queues these jobs.
- Relocation fields are compared by position and kind only. No call target or data address is claimed.
- The other functions in `src/jobs.rs` were tried for other jobs of the cluster. The census selected none of their bodies
  (0x565ccf0 and 0x5665070 were registered by an abci packet first and were not compared here).
- The windows are rayon-core dependency code (`dependency: vendored-crates`), not first-party credit.
  No component gate changes.

## Replay

```sh
p=research/work-items/RE-002-node115-p04-rayon-jobs
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py"
python3 -m unittest tests/test_p04_rayon_jobs_115.py -v
python3 "$p/census.py" --build work/a && python3 "$p/census.py" --build work/b
python3 "$p/census.py" --write work/a work/b
```

Raw output is in [offline.log](offline.log).
