# RE-009 · #11359 · Sequence fields in checkpoint slot 32

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

These P alternatives all append a count even for an empty collection.
Their payload child stays absent until an element contributes to it.
The previous reader dropped the containing tracker on these inputs.

## Observed dispatch

The first column gives the hexadecimal jump-table index. The raw tag
adds 0x14. Each row is bound to the earlier P table by child, descriptor,
field size and offset. The replay checks the visit and create relocations
for 14 descriptors and hashes the 30 exercised bodies listed in the oracle.

| P | Visitor | Reconstructed field |
| --- | --- | --- |
| 06 | 0x459cee0 | A byte string and a vector. 0x3d69f20 strides by 16. 0x459c760 sends the first eight bytes and byte 8 to separate children. |
| 0a | 0x45070f0 | A native tree of four-byte keys. The node starts with the parent. Keys start at 8, the parent index and length are at 0x34 and 0x36, and edges start at 0x38. |
| 16 | 0x4507910 | 0x3d6ada0 walks consecutive eight-byte elements. |
| 24 | 0x45079b0 | The word at 56 precedes two address vectors at 8 and 32. 0x3d68520 walks 20-byte elements in each. |

## Checks

From the root, with the pinned artifact, Linux Rust 1.95.0 and Python
dependencies of the earlier VTG packets installed, run the following.

```sh
python3 -B research/work-items/RE-009-node115-vtg-sequences/replay.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml
```

The static interpreter reads the ELF as data. Twenty-four images include
empty and nonempty vectors, different lengths on each side of the pair,
a ten-key leaf and a two-level tree. Four repeated-arm cases and a mixed
case test accumulation. Ten padding changes preserve the encoding and
twenty payload changes affect it. Rust compares the encoded tree and
digest both for a record and for its map key. Independent controls check
field types, lengths, ownership, parent pointers and duplicate set keys.

The counts and selected original failure are in `offline.log`. Eleven P
alternatives remain unresolved at this revision. This does not establish
general checkpoint support or a byte-equivalent executable.
