# JSON element representation in the shared file reader

RE-001 #3929, foundation shared file reader. Linux x86-64 node #115.
All addresses are ELF virtual addresses. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [reader comparison](README.md) and [blocking output drop](../RE-012-node115-node-runtime-blocking-output-drop-wave28/)
independently support 20-byte elements. Which representation does the
JSON arm consume, and does the split copy change the element order?

## Observation

The JSON sequence path reads each element through a **hex string**
visitor with an exact 20-byte destination. The length check applies
to 40 bytes of string content after an optional lowercase `0x`.
It counts bytes before the decoder processes them. This distinguishes
the wire representation from a generic JSON array of twenty numbers.
The [generic visitor proof](../RE-002-node115-dep-vendored-crates-impl-serde-proof/)
and [decoder comparison](../RE-002-node115-i11387-pair-b/) already cover
the shared implementation. The [artifact envelope](../RE-012-node115-gossip-artifact-envelope/)
and [validator configuration](../RE-012-i3927-validator-config-policy/)
also trace the scalar reader. The latter supplies a 32-byte destination.
Here the sequence visitor supplies a 20-byte destination and moves
the result into vector storage with the six ordered writes below.

The [static replay](elements.py) follows direct calls from `0x5a96140`
to `0x50dc740`, then through `0x5258520`, `0x525de60` and
`0x58ce580`. The sequence arm tests for `[` at `0x525dede`.
After lookahead, `0x58ce647` through `0x58ce66a` clear 16+4 bytes
and set up three words at RSP+80 holding zero, RSP+48 and 20.
At `0x58ce678` that descriptor goes to `0x525f7d0`, whose quoted
path copies the three words and calls `0x4ef71b0` at `0x525f8ac`.
Both prefix branches use the zero first word to select the equality
test at `0x4ef7224`. The third word is doubled. The second word is
passed to the existing decoder through the relocation at `0x64e0bd0`.

## Copy after success

All offsets below are decimal bytes. The source starts at RSP+48 in
`0x58ce580`. The destination is RBX+R13. The stores run in this order.

| Store VA | Source and destination offset | Width | Intermediate |
|---|---:|---:|---|
| `0x58ce5e1` | 4 | 2 | RSP+12 then AX |
| `0x58ce5eb` | 0 | 4 | RSP+8 then EAX |
| `0x58ce5ef` | 6 | 1 | R15B |
| `0x58ce5f4` | 7 | 8 | R14 |
| `0x58ce5f9` | 15 | 4 | R12D then EBP |
| `0x58ce602` | 19 | 1 | EBP shifted left 32, then back right 32 |

The optional call at `0x58ce6bf` precedes the stores. On normal return
the path reloads RBX at `0x58ce5d0`. The other branch goes directly
to `0x58ce5d5`. Both paths use stack spills and System V callee-saved
registers for the element. The shift and OR combine bytes 15 through 19
in one register. Each source index lands at its own offset exactly once.
The code increments the element count by one and R13 by twenty. The
lookahead exit at `0x58ce706` copies that count to output+16 and the
first two words to output+0.

## Limits and reproduction

The [log](elements.log) records VAs, instruction bytes, two relative
bindings and eight rejected changes, including a shifted source and a
shifted destination. The replay verifies selected normal paths and
assumes the optional call preserves the saved state and spill slots.
The gate tests alone do not prove successful decoding. The MessagePack
arm, concrete source type, task scheduling and runtime contents are
outside this comparison. No captured code ran and no additional byte
coverage is claimed. Next compare the alternate MessagePack element path.

From repository root with the pinned #115 ELF, source reference
`e558ef9e57044b574eaedf34351c5647cdc0fb97`, macOS arm64, Python 3.14.5
and Capstone 5.0.7:

```bash
p=research/work-items/RE-001-node115-heartbeat-config
python3 -B "$p/elements.py" | diff -u "$p/elements.log" -
python3 -B -m unittest discover -s tests -p test_json_element_copy_115.py
```
