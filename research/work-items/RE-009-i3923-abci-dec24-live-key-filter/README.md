# RE-009 #3923 · Parallel live-key filters

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: which selection do the twin rayon helpers 0x5b36980 and
0x5b36e50 make over the rows of an account map, and which source gives their bytes?

## Result

| Range | Raw equal | Equal outside relocations | Fields |
| --- | ---: | ---: | ---: |
| 0x5b36980..0x5b36e48 | 1146/1224 | 1132/1132 | 23 |
| 0x5b36e50..0x5b37318 | 1146/1224 | 1132/1132 | 23 |

2,448 bytes, relocation-qualified, not raw-equal. The exception tables are equal too. Both are rayon's
`bridge_producer_consumer::helper` with an inlined predicate, tagged `vendored-crates`: no first-party credit.

## Observations

- Source shape: `map.par_keys().filter(|user| f(user)).copied()` over an `IndexMap` with 20-byte keys and 0x60-byte
  rows. The callers 0x4e37250 and 0x4e37630 collect the lists into an `IndexSet`.
- The predicate keeps a key if one of these holds. Only a key that fails all of them is dropped.
  1. The last 8 key bytes, little-endian, modulo 40 differ from the round number passed in.
  2. 0x5575f60 (second copy: 0x5575680) returns nonzero for one of the classes 0 to 4, asked in that order.
  3. The key is in the map at offset 0x47c8 (second copy: 0x3c58) of the state.
- The twins differ in that offset and in two callees, the value function and `in_worker` (0x59ee2f0, 0x59ee780).
  The probe compiles both copies and checks each against its own callees.
- The split panic matches in text and Location: `rayon/src/slice/mod.rs` 843:40.

## Inference and limits

- Names are ours, "round" and "account class" included. The value functions are declared, not rebuilt.
- The build conditions are those of the
  [funding mark packet](../RE-009-i3923-abci-dec24-funding-mark-collect/README.md): position-independent code, a layout
  with `in_worker` in another codegen unit, and one key type per copy so that `ListVecFolder::complete` has one caller.
  In #115 both copies share the list drop 0x567a550, `grow_one` 0x43bc600 and `IndexMap::get` 0x4716880, so a single
  key type in the original is just as possible.
- The unit count and the functions in `ballast` only move the unit boundary and say nothing about the original.
- The two callers are open; the probe's version of them has 1,031 bytes and #115 has 980.
- Component `exchange` as for the neighbouring collectors. No gate changes.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-i3923-abci-dec24-live-key-filter/verify.py --self-test --rebuild
    python3 -m unittest tests/test_abci_i3923_dec24_live_key_filter_115.py

`--rebuild` compiles `probe/` twice in different directories, each with an empty CARGO_HOME, and compares both with
`bodies.bin`. Rayon, indexmap and their dependencies are path patches to vendored crates in `src/`; `Cargo.lock` has
no registry entry. `--self-test` requires 12 corruption controls to fail for the stated reason. Output:
[offline.log](offline.log).
