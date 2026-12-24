# RE-009 #3923 · Parallel projection of map entries to rows

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: which source gives the bytes of the rayon helper 0x5b399f0, left
open by the [filtered collector](../RE-009-abci-filtered-collect/README.md) with 678 of 1,269 bytes?

## Result

| Range | Raw equal | Equal outside relocations | Fields |
| --- | ---: | ---: | ---: |
| 0x5b399f0..0x5b39ee5 | 1198/1269 | 1185/1185 | 21 |

Relocation-qualified, not raw-equal. The exception table is equal too. The body is rayon's
`bridge_producer_consumer::helper` with an inlined closure, tagged `vendored-crates`: no first-party credit.

## Observations

- Input is a slice of 0x98-byte `IndexMap` buckets: value at 0, hash at 0x78, 20-byte key at 0x80. The value comes
  first, so its type has a niche (the probe uses a vector capacity).
- The closure holds one pointer to a pair of pointers. It copies the key, builds the 16-byte pair of tag 1 and the
  12 bytes behind the first pointer, and calls 0x4d53a50 with key, second pointer, that pair and the value.
- An absent projection (capacity 2^63) is skipped. Otherwise the key and the 0x70-byte result form a 0x88-byte row.
- The split panic matches in text and Location. All 21 fields reach the expected functions, among them the row
  cleanups 0x5b0b540, 0x5b131a0, 0x562b200 and the list drop 0x567a320.

## What gave the match

- The earlier build kept the serial fold out of line. Here every folder method is in the unit of the helper, and
  `in_worker`, `LinkedList::drop` and `push_back` are in others. With the list code in the unit of the helper the drop
  loop is inlined (1,304 bytes).
- The rows and their `push` live in a dependency built as `pic`, so `grow_one` is reached through the GOT.
- The scratch key and the time live only for the projection call, and the test for `None` stands apart from the
  construction of the row. Written with `?` the final key is stored in another order (1,269 bytes, 4 differing lines);
  written with `map` the registers change (1,267 bytes).

## Inference and limits

- Names are ours, "time" and "row" included. 0x4d53a50 is declared, not rebuilt, and has no window.
- The statement form of the closure is one that fits. Others that compile to the same code are not excluded.
- The unit count and the `ballast` modules only move the unit boundary and say nothing about the original.
- Component `abci` as for the collector 0x5b34100 and the cleanups. No gate changes.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-i3923-abci-dec24-row-filter/verify.py --self-test --rebuild
    python3 -m unittest tests/test_abci_i3923_dec24_row_filter_115.py

`--rebuild` compiles `probe/` twice in different directories, each with an empty CARGO_HOME, and compares both with
`bodies.bin`. Rayon, indexmap and their dependencies are path patches to vendored crates in `src/`; `Cargo.lock` has
no registry entry. `--self-test` requires 13 corruption controls to fail for the stated reason. Output:
[offline.log](offline.log).
