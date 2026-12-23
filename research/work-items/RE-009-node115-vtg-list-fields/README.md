# RE-009 · #11359 · P list runners in checkpoint slot 32

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Three formerly unsupported P fields forward one item per list. Neither
the order of the physical offsets nor a raw copy of the object describes
the collector. The reader and ABCI reducer now share the relative offsets
and kinds. A mismatch in list size, element shape or inner tag invalidates
the field.

| Index | Visitor | Runner | Relative offsets in child order |
| --- | --- | --- | --- |
| 0x20 | 0x44f3810 | 0x41ad3c0 | 80, 32, 56, 0, 16, 101, 102, 100, 103 |
| 0x22 | 0x4732150 | 0x41ad070 | 0, 53, 24, 48, 52 |
| 0x57 | 0x459cce0 | 0x41ad3c0 | 16, 40, 64, 88, 160, 112, 0, 161, 136 |

All three fields start at offset 8 in P. Add 0x14 to each index for the
raw tag. At relative offset 103 in the first form, sentinel 2 suppresses
a two-way ordinal. The payload is written to a separate nested child by
0x43d1450. At relative offset 52 in the second form the payload is a
three-way ordinal. No domain names are assigned to these values.

## Reproduce offline

From the root with the pinned artifact, the earlier VTG interpreter
dependencies and Linux Rust 1.95.0 installed, run the following commands.

```sh
python3 -B research/work-items/RE-009-node115-vtg-list-fields/replay.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

The first interpreter pass stops before each list runner and records
all 23 data pointers and descriptors. A separate pass interprets the
writers on 86 individual images and three accumulated sequences. It
covers the 16 combinations of the two optional buffers and two word
selectors in 0x20, all six ordinal and flag pairs in 0x22, and all 64
presence patterns of the six buffers in 0x57. Flipping the byte past
each descriptor leaves its result unchanged. The oracle includes
hashes of 37 bodies, the synthetic images and the reference digests.

The integration test compares encoded trees and roots as both records
and keys. Separate malformed images omit each nonempty buffer, alias two
buffers or exceed the ordinal range. `offline.log` includes the original
failure. Six indexed P alternatives remain unresolved at this revision.
No full checkpoint or module gate changes.
