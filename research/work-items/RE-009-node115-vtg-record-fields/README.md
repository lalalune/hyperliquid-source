# RE-009 · #11359 · Optional record projections in VTG

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Layout

In the P switch at 0x4719570, indices 0x1e and 0x56 use related nested
records. Add 0x14 to get the stored first word. With an unsupported field
the old compact reader dropped slot 32 for both uses of P.

* At index 0x1e the ordinal byte at 48 goes first, widened to LE64 under
  its own child. The next descriptor points to 40 bytes at offset 8.
  Visitor 0x4719400 tests the low dword for 2 (absent).
* Index 0x56 takes 48 bytes at offset 8. Visitor 0x471b7f0 selects a
  single word at relative offset 8 for dword 3. Otherwise 0x45a45a0
  supplies the trailing word at 40 before the shared 40-byte record.
  Its dword 2 suppresses both payloads. Each alternative still supplies
  its own discriminant.
* Shared visitor 0x4734a70 hands four lists to 0x41ad9a0. Relative
  offsets 16 and 24 use zero as the absent sentinel around the word at
  8, which is selected by low dword 1. Offset 32 is unconditional.
  Dword 0 leaves the middle optional word absent.

The ordinal and layout names are descriptive. Rust rejects unrecognized
tags. The static replay only supplies the established cases.

## Reproduce offline

From the root, with the pinned artifact and the dependencies of the VTG
interpreter available, run the following commands.

```sh
python3 -B research/work-items/RE-009-node115-vtg-record-fields/replay.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

The interpreter reads the artifact as data and records ten descriptors
and 23 body hashes. Thirty-seven single images cover both zero sentinels
in all four combinations under both present dword cases. Two same-arm
streams and one mixed stream check accumulation. Changing the upper
dword of each tag leaves the result unchanged. A second control changes
one word in each image and checks the expected effect or absence of an
effect. Rust compares the encoding and digest in both P positions and
rejects six invalid tag images in both positions.

See `offline.log` for the previous failure and Linux replay. Nine P
alternatives remain unresolved at this revision. The results establish
neither whole checkpoint equivalence nor a full module gate.
