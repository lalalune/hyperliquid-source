# RE-002 #3929 · Rebuild 63 list and index root visitors

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI state roots and RR-04, base `d17c249df`. The
[constructor packet](../RE-002-node115-elf-root-constructors/README.md)
paired visitors with receiver sizes and leaf descriptors. Which containers
do the receivers of 24, 56 and 72 bytes hold, and in what order are they
hashed?

## Evidence

Change types: non-ui

Proof of change: [Independent Rust](lists.rs) models two containers.
[Replay](replay.py) compares 37 layouts with the 160 visitors that share a
receiver size, alignment 8 and child count with one of them. It matches 63
complete FDEs, 34,578 bytes. Differences lie only in 3,004 bytes of
relocation fields, and 31,649 bytes are equal before placement. Each
visitor accepts one layout.

| Receiver | Model | Children | Matches |
| --- | --- | --- | ---: |
| 24 | `Vec<T>` | items, u64 length | 33 |
| 56 | Index ending at the item count | keys, values, u64 length | 4 |
| 72 | Index with 16 further bytes | keys, values, u64 length | 26 |

The index is a dense entry vector followed by a raw hash table, as in the
public indexmap layout. Entries are visited in vector order, so the hash
does not affect the order. The length comes from the table's item count at
offset 48, not from the vector. Field order inside an entry varies with
the key and value types, and the matches fix it per type:

| Entry order | Layouts | Matches |
| --- | ---: | ---: |
| hash, key, value | 3 | 9 |
| hash, value, key | 2 | 2 |
| key, hash, value | 1 | 1 |
| value, hash, key | 14 | 18 |

Every relocated operand is resolved and checked. Leaf vtables are RELRO
descriptors whose size and alignment words equal those of the compiled
vtables. Imports resolve through RELATIVE GOT slots to the allocator,
`grow_one` and the u64 leaf at 0x14199b0 and 0x14196d0. The 51 helper calls
reach functions matched by the
[helper packet](../RE-002-node115-elf-root-groups/README.md) with the
same child count. The 12 visitors of 531 bytes contain that helper inline,
which the same source gives once the leaf payload is small.

Item, key and value layouts were read from the descriptors, so the match
confirms them. The containers, entry orders, traversal and argument order
are the model's. `repr(C)` pins each entry order here, and does not claim
that the target does. Type names, leaf contents, the payload types and
the u64 leaf body are stand-ins or open. The last 16 bytes are never
read; calling them hasher state is an inference. Landing pads are compared as code, the LSDAs are not.

[Records](records.json) list resolved VAs per FDE in field order, and the
body, relocations and leaf sizes per layout. Offsets in
[bodies.bin](bodies.bin) are cumulative body lengths. All addresses are
ELF VAs. No captured code was run. Open: the other 97 candidates, which
include ordered sets of the same receiver size. No gate change.

Test results: [Offline tests](offline.log) cover wrong leaf sizes and
alignments for every match, wrong helper child counts, and each unmasked
byte and shifted operand of three bodies. Synthetic Rust tests check the
hashing order of both containers, including the table length.

Runtime logs: [Compilation and replay](offline.log) on Linux x86-64
with rustc 1.95.0, Python 3.12.3 and pyelftools 0.33. Only synthetic
Rust tests ran.

## Reproduce from repository root

```bash
p=research/work-items/RE-002-node115-elf-root-lists
for d in work/lists-{a,b}; do bash "$p/build.sh" "$d"; done
work/lists-a/large-test
work/lists-a/small-test
python3 -B "$p/replay.py" work/lists-{a,b}
python3 -B -m unittest -v tests/test_elf_root_lists_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Pass --write with both builds to regenerate the records and bodies.
Replay without build arguments checks the retained object bodies.
