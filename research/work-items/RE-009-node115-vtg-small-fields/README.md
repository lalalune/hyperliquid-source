# RE-009 · #11359 · Nine more P alternatives in slot 32

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The compact reader dropped the entire tracker when one of these fields
appeared either in the record or as its associated map key. The reader
now extracts the fields in the order supplied by the P dispatcher. The
ABCI collector checks the tag domain and appends to the existing children.

## Observations

Indices are zero-based in the P jump table. Add 0x14 for the raw first
word. Offsets are relative to the 240-byte P input. The prior dispatch
table in `../RE-009-node115-vtg-p-variants/arms.tsv` preserves the earlier
unknown classifications. The replay checks those indices against static
dispatch, then checks each descriptor's size and both method relocations.

| Index | Offset | Visitor | Projection |
| --- | --- | --- | --- |
| 3a | 8 | 459ca20 | Append one byte through 141b700. |
| 48 | 16 | 1419620 | Append one byte before the word at 8 and byte at 17. |
| 50 | 72 | 45144f0 | Byte 3 means absent. Otherwise enter the nested ordinal. Other fields follow at 24, 48, 8. |
| 52 | 8 | 44ebe70 | Widen one of three ordinal bytes to LE64 under child 0. |
| 5d | 56 | 472ec60 | Widen one of four ordinal bytes before two buffers. |
| 63 | 8 | 4718ad0 | Test the low dword. Case 1 contributes words at +8, +16. Both cases contribute the widened ordinal. |
| 68, 6a | 8 | 47151c0 | Case 3 contributes the second word. All four contribute the first. |
| 6e | 8 | 45145f0 | A nonzero first word contributes both in reverse order under the present branch. |

The names describe observed layouts. No business meaning is inferred for
the tags. The parser refuses unsupported ordinal values. Synthetic corrupt
inputs are only exercised against the independent Rust implementation.

## Reproduce offline

From the repository root with the pinned node artifact, the Python
dependencies of the earlier VTG packets and Linux Rust 1.95.0 installed,
run the following commands.

```sh
python3 -B research/work-items/RE-009-node115-vtg-small-fields/replay.py
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml
```

The interpreter reads the target as data. It reuses the P harness and
reference encoding from the earlier packet. The oracle records 22
unwind-bounded bodies, 29 inputs, nine same-arm sequences and a mixed
sequence. It checks each single image with one unused byte flipped and
with an alternate selector fixture. The latter may also change payload.
Rust compares both encoded reduction trees and their roots in both uses
of P. Twelve malformed images exercise both uses. See `offline.log` for
the earlier failure and the Linux results.

This leaves 25 of the 114 indexed P alternatives unresolved at this
revision. It does not establish full checkpoint handling, runtime parity,
linked byte identity or the module acceptance gate.
