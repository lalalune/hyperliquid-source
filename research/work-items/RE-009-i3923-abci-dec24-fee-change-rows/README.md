# RE-009 #3923 · Parallel fee change rows

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: neither the captured
binary nor anything compiled here is run. Question: what does the rayon helper 0x5b359e0 collect, and which source
gives its bytes?

## Result

| Range | Raw equal | Equal outside relocations | Fields |
| --- | ---: | ---: | ---: |
| 0x5b359e0..0x5b35f76 | 1361/1430 | 1346/1346 | 21 |

Relocation-qualified, not raw-equal. The exception table is equal too. The body is rayon's
`bridge_producer_consumer::helper` with an inlined closure, tagged `vendored-crates`: no first-party credit.

## Observations

- Input is a slice of 0x60-byte `IndexMap` buckets: hash at 0, value at 8, 20-byte key at 0x48.
- For each entry the closure calls 0x54c2af0, the registered fee updates of a user and its sub-accounts. It passes
  the copied key, one reference taken as is, and a u32, a u64 and a 16-byte pair read through captured references.
- The result is a vector of 0x98-byte elements without drop glue. A user with an empty vector is left out and the
  spare capacity is freed. The others form 0x30-byte rows, key first.
- The key and the value reference are stored together as one item although the callee gets only the key.
- The split panic matches in text and Location. All 21 fields reach the expected functions.

## What gave the match

- `(!changes.is_empty()).then_some((*user, changes))`. With `if changes.is_empty()` the vector is read in two steps and
  the frame grows by 16 bytes.
- The row is a tuple. A struct of the same fields puts the vector first.
- The value stands behind the hash although it is the larger field. rustc does that if its niche lies near its end, so
  the probe ends the value in a `bool`.
- Layout: the list code in the unit of the helper (the drop loop is inlined here), `in_worker` in another.

## Inference and limits

- Names are ours, the "day", "volume" and "tier" arguments included. The contents of value and change are stand-ins.
- `then_some` is one form that fits. A length test before the row is built gives the same bytes.
- 0x54c2af0 is declared here; its own evidence is in the fees packets.
- The unit count and the `ballast` modules only move the unit boundary and say nothing about the original.
- Component `fees` as for 0x54c2af0 and the list drop 0x567a600; the inventory lists the body under abci. No gate
  changes.

## Reproduce

From the repository root, with rustc 1.95.0, Python 3.12 and pyelftools:

    python3 research/work-items/RE-009-i3923-abci-dec24-fee-change-rows/verify.py --self-test --rebuild
    python3 -m unittest tests/test_abci_i3923_dec24_fee_change_rows_115.py

`--rebuild` compiles `probe/` twice in different directories, each with an empty CARGO_HOME, and compares both with
`bodies.bin`. Rayon, indexmap and their dependencies are path patches to vendored crates in `src/`; `Cargo.lock` has
no registry entry. `--self-test` requires 13 corruption controls to fail for the stated reason. Output:
[offline.log](offline.log).
