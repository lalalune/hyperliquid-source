# RE-001 #3929 · Which part of each perp_to_annotation row reaches the value writer?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `e558ef9e57044b574eaedf34351c5647cdc0fb97`. Foundation,
static supplement to the [map writer](README.md). ELF virtual addresses.

**A split-slice row places an eight-byte key before a 112-byte value.
The tree uses separate addresses for the same pair.** The serializer
accepts two pointers in either case. A contiguous 120-byte view would
misread tree values.

## Evidence

The [parent packet](README.md) identifies the collection at 0x220c680
and the call at 0x220c7fb. The other call at 0x220c895 also reaches
0x228dee0. In both, RSI receives RAX and RDX retains the value pointer.
The branch at 0x220c886 selects the output path after the null-key check.

| Source | RAX key | RDX value | Evidence |
|---|---|---|---|
| Iterator tag 2, nonempty | Current row B | B+8 | 0x220c859 advances by 120, 0x220c865 forms the value |
| Other path, nonempty | N+1240+8i | N+112i | 0x220c873 calls 0x238c900, 0x238cad1..0x238cae2 forms the pair |

N is RSI and i is RCX at the tree return block. The other return clears
EAX. The [info readers](../RE-015-i3921-perp-categories-115/) share
this iterator and identify a parent word at +1232. Eleven 112-byte
values end there, followed by that word and the key region. The new
trace follows these two addresses into the MessagePack writer.

At 0x228deee the tuple saves RDX in RBP and moves RSI to RDX. The
optional reserve at 0x228e0db restores this latter pointer through R12.
The tuple initializes count two and calls 0x2296160 at 0x228df58.
The key load at 0x229622f reads a full qword before calling 0x25e9f10,
consistent with the [independent key trace](../RE-007-node115-hip3-oi-cap-pairs/).
On the successful direct continuation the tuple passes RBP in RSI to
0x274abc0 at 0x228e018. Its success check precedes the final call to
0x22999e0. The alternate sequence contains a save and reload of RBP
at 0x228dfa4 and 0x228e004.

## Cross-check against Annotation

The [two registered value writers](../RE-004-i3908-p02g-order-core-pretty/windows.json)
at 0x274abc0 and 0x5177440 and the [other sink](../RE-002-node115-annotation-record-encoders/)
at 0x5177db0 have the same five count tests. The first two use the
serializer flag at +27 and inline one-byte MessagePack keys. The
third uses +11 and passes length one to the string writer.
Their offsets agree with [pretty JSON](../RE-001-node115-annotation-pretty/).
Applying the +8 projection gives the following offsets, in decimal.

| Key | Test at value offset | Deque row offset |
|---|---|---|
| l | dwords 96, 100, 104 differ as a group from (0xf6401a, 0, 0) | 104, 108, 112 |
| c | nonzero word at 16 | 24 |
| d | nonzero word at 40 | 48 |
| n | word at 72 differs from 2^63 | 80 |
| k | nonzero word at 64 | 72 |

Each unsigned comparison with one followed by SBB against -1 adds
one for a nonzero length. NEG followed by SETNO excludes only 2^63.
The model tests all 32 presence masks with each of the three possible
single-word time changes, against all three decoded offset lists.

## Replay and limits

From repository root with the pinned FDE index. Checked with Capstone
5.0.7 and Python 3.14.5 on macOS arm64.

```sh
p=research/work-items/RE-001-node115-residual-annotation-map
python3 -B "$p/projection.py" | diff -u "$p/projection.log" -
PYTHONPATH=tests python3 -B -m unittest test_annotation_projection_115
```

[projection.log](projection.log) gives raw instruction blocks with
exclusive ends, inline stores, all eleven synthetic projection pairs
and twelve rejected operand mutations. These are selected instruction
checks and independent fixtures. Assume valid structures and normal
System V returns. This does not establish the source type names,
full tree traversal, every error path, actual tree occupancy or deployed
values. No captured code execution, new byte registration or gate change.
