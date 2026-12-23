# RE-009 · #11359 · Vote-key streams inside VTG

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

P index 0x54 invokes the 176-byte visitor at 0x43d10f0 directly. Index
0x5e invokes 0x4513a70, which treats 2^63 + 20 as absent. Otherwise it
calls 0x459d000. That outer visitor can place the first visitor's result
under child 9. The same two visitors were previously traced for slot 39
in `../RE-009-node115-validator-vote-key`.

A reduced vote hash cannot be inserted independently for each input.
Consecutive records can write to the same children before any reduction.
The reader reuses the slot 39 decoder and its validation. The ABCI
projection retains the vote's checked raw streams, appends them in
encounter order and reduces after all contributions. The slot 39 batch
still rejects duplicate keys. Repeated P values can contribute across
different records. The outer discriminant is child 15 and the inner
discriminant is child 18.

## Reproduce offline

Use the pinned artifact with the previous VTG packet dependencies and
Linux Rust 1.95.0. From the repository root run the following commands.

```sh
python3 -B research/work-items/RE-009-node115-vtg-vote-projections/replay.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

The first pass intercepts the P item-list helper. The separate writer
pass interprets all the way through the vote projections. It checks 13
inner cases on both paths, six other outer alternatives, and absence.
The 65 individual images, 32 repeated-case pairs and seven mixed streams
yield 104 expected trees and digests. The packet records 73 visited
bodies. The local allocation model uses bounded interpreter memory as
in `../RE-009-node115-vtg-nested-maps`. The original captured executable
is read as data only.

The Rust integration test checks both record and key positions, drops
pointed-to data for every nonempty fixture and tests reserved tags.
See `offline.log` for the original failure and Linux results. Two P
indices remain unresolved at this revision. No full module gate changes.
