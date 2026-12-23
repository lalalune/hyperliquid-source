# RE-009 #11359 · Six B-tree paths in compact slot 1

**Component** — abci / checkpoint root. **Target** — Linux x86-64 hl-node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `979e2fa219541d989738686f494d3d5c00d0d557`. Relevant
reader and interpreter paths also checked at
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.

The [earlier packet](../RE-009-i11359-compact-perp-dexs/README.md)
bound the ring paths. The reader at the reference revision returned
`None` for a populated tree in any of the six maps outside the book vector.
This packet follows each tree iterator to its key and value pointers, then
compares the complete slot writer with every mixture of trees and wrapping
rings in a single synthetic perpetual DEX. [Slot 1 of the compact index](../RE-009-node115-complete-compact-roots/slots.tsv)
is the only input changed in the final synthetic root comparison.

## Evidence

Change types: non-ui

Test results: 30/30 tree handoffs at heights 0 through 2, 64/64 populated
layout combinations with identical collector trees and six duplicate-key
controls with distinct digests. Two offline runs produced identical logs.

Proof of change: [slot1.tsv](slot1.tsv) contains a 24-byte header for
Exchange +0x3ac0, 59 decimal allocation IDs and byte strings, the full
4,732-byte reduction encoding and its digest. The paired
`src/hl-node/tests/checkpoint_perp_trees.rs` compares those bytes, the
digest and the [synthetic 59-slot root](sealed-root.txt) to the Rust reader.
That test's build and before/after results belong to
`RE-009-i11359-pair23-A-perp-trees`.

Runtime logs: [offline.log](offline.log) contains selected instruction
bytes, ELF virtual addresses, descriptor relocations, pointer comparisons,
malformed-header outcomes, individual layout results and the 89 FDE
ranges reached across the 64 populated layouts. FDE ends are exclusive.
The ranges and SHA-256 values identify interpreter input. No code
equivalence, normalization, matched windows or acceptance gates are claimed.

## Reproduce

From the repository root with Python 3.12.14 and Capstone 5.0.7. Tested
on Darwin arm64. The Python interpreter reads the authenticated ELF as
data. No node process, live capture or networking is involved.

```sh
set -eu
p=research/work-items/RE-009-i11359-pair23-B-compact
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -B "$p/replay.py" > work/i11359-perp-trees.log
diff -u "$p/offline.log" work/i11359-perp-trees.log
```

## Observed map handoffs

The existing `abci_hash_slots_115.bind` checks the builder and slot table
at 0x4e34ce0 and 0x54423c0. Slot 1 uses pointer 16 and descriptor 0x64a8188.
Its constructor is 0x41f7be0. Visitor 0x4307630 jumps to 0x3d689f0,
whose 0x200-byte stride and descriptor 0x647a1f0 lead to 0x43071c0.
The replay follows RIP-relative descriptor addresses and their +24
visitor relocations. The series offset is 24 + 288. The address maps
start at 392 + 24 and 392 + 56. The inner maps start at their outer
values. Names here describe reader paths, with no claim about source
type names.

| Field within DEX | Ring stride | Visitor → iterator | Parent | Keys / stride | Values / stride | Count | Edges |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |
| Series +312 | 32 | 0x3c5b330 → 0x37c4880 | 0 | 0x8 / 8 | 0x60 / 24 | 0x16a | 0x170 |
| Left +416 | 56 | 0x3c6b9c0 → 0x37c3db0 | 0x160 | 0x168 / 20 | 0 / 32 | 0x246 | 0x248 |
| Right +448 | 56 | 0x3c4fb40 → 0x37c3db0 | 0x160 | 0x168 / 20 | 0 / 32 | 0x246 | 0x248 |
| Left inner | 112 | 0x3c4e870 → 0x37c78d0 | 0 | 0x8 / 8 | 0x60 / 104 | 0x4da | 0x4e0 |
| Right inner | 96 | 0x3c55cd0 → 0x37c9e40 | 0 | 0x8 / 8 | 0x60 / 88 | 0x42a | 0x430 |
| Names +480 | 120 | 0x3c50a40 → 0x37c76a0 | 0x4d0 | 0x4d8 / 8 | 0 / 112 | 0x532 | 0x538 |

Tree headers are four little-endian words holding 1 << 63, root, height
and count. Each iterator loads a two-byte parent index immediately before
the two-byte node count. For the series map, 0x37c4980 loads the parent,
0x37c498f reads the index and 0x37c4999 compares it with the parent's
count. At 0x37c4a41 through 0x37c4a4d the pointers become node + 8 +
8i and node + 0x60 + 24i. A generic layout based only on ring stride 32
would select a different key and value arrangement.

The [map interpreter](../RE-009-node115-tracker-map-traversal/emulate.py)
infers parent, index, length and edge positions from the iterator. Two
entries determine the affine key and value addresses. Independently
shaped trees with 1, 11, 11, 24 and 77 entries check both pointer lists
and descriptors at the 0x41adc70 handoff. In-order traversal gives the
left leaf, the separator and the right leaf. A 12-slot ring at head 8
visits 8 through 11 then 0 through 6.

## Writer, order and malformed controls

For the full comparison the [collector](../RE-009-node115-vtg-p-variants/emulate_p.py)
interprets the constructor, visitor, 0x41adc70 and child writers. The
8 MiB synthetic heap uses allocator, release, copy and platform hooks.
The [independent reduction reference](../RE-009-node115-hash-signature-tracker-root/reference.py)
encodes and hashes the raw tree. No Rust output generates expected bytes.
Each mask bit selects a tree in table order, with unset bits selecting
rings. Each tree holds 5 + 1 + 5 entries. Both inner trees sit on the
outer separators. The equality check covers every raw leaf stream,
including optional strings and quantities. The book vector is empty.

* A zero count handed over no pairs and count zero, including with inactive
  pointer and height words set to all ones. A null root and count one
  handed over no pairs and count one.
* For an 11-entry tree, declared counts 0, 1 and 10 produced exactly
  those prefixes. Count 12 reached the indirect call through 0x64df830,
  relocated to 0x1680c10, in all six cases. Interpretation stops at the
  panic hook. No unwind or recovery behavior is inferred.
* Duplicating the first left key into the first right key of a tree
  changed exactly key index 6 in its stream. All six complete visitor
  calls returned success. The Rust reader deliberately withholds a
  result for inconsistent counts, missing allocations and duplicate
  keys. Those checks protect the reconstruction from malformed supplied
  memory images. The writer observations cannot establish native
  persisted-file rejection behavior.

## Comparison boundary

The empty slot matches the [sealed oracle](../RE-009-node115-complete-compact-roots/oracle.json).
Its 59 indexed encodings reproduce the baseline root. Substituting just
the new slot yields a 37,303-byte root preimage at synthetic height 41.
The other 58 encodings are reused, with no new coverage claimed for those
slots. No general populated book, arbitrary allocation graph, compiled
function match, complete relocation closure, historical voter set,
certificate check or persisted checkpoint replay is established. Issue
#11359 remains open. The next question is whether the native checkpoint
decoder materializes the same six maps and order from a documented file
at height H before replay to a recorded later root.
