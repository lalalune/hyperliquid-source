# RE-009 #3923 · Outer rayon for_each over 0x510-byte rows

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: are the two callers of the per-map helper 0x3ec0880
plain rayon library code, and which source shape gives their bytes?

## Result

| Range | Raw equal | Equal outside relocations | Fields |
| --- | ---: | ---: | ---: |
| 0x5b34540..0x5b346c9 | 376/393 | 373/373 | 5 |
| 0x5b346d0..0x5b34859 | 376/393 | 373/373 | 5 |

786 bytes, relocation-qualified, not raw-equal. Both are `rayon::iter::ParallelIterator::for_each` over
`&mut [Row]` with `size_of::<Row>() == 0x510`, with the bridge callback and its sequential loop inlined.
They are tagged `vendored-crates`: this is rayon code, not first-party abci code.

## Observations

- With one thread or one row the body loops over the rows itself and calls 0x3ec0880 for each row's map.
  Otherwise it joins through `in_worker`: 0x59ee3c0 for the first body, 0x59edd40 for the second.
- Those two callees are different functions, so each body has its own compiled copy in the probe. No compiled
  body is credited at an address where its relocations reach something else.
- Every function a relocation reaches is a registered window whose label names the symbol our object asks for.

## Inference and limits

Row, map value and mark types are stand-ins that keep the observed offsets. All names are ours. The two
closures are written identically; what separates the two call sites in #115 is not established. The per-entry
work (`ext_visit`) is an external contract. The component `exchange` follows the registered callees.
No gate changes.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-i3923-abci-dec24-rayon-outer-foreach/verify.py --self-test --rebuild
    python3 -m unittest tests/test_abci_i3923_dec24_rayon_outer_foreach_115.py

`--rebuild` compiles `probe/` twice in different directories, each with an empty CARGO_HOME, and compares both
with `bodies.bin`. All dependencies are path patches to vendored crates already in `src/`; `Cargo.lock` has no
registry entry. `--self-test` requires 7 corruption controls to fail for the stated reason. Output:
[offline.log](offline.log).
