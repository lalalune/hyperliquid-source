# RE-009 · #3923 · The inlined history split in both ABCI apply paths

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Issue lalalune/hyperliquid-source#3923, worker a. Original base
`81c2cd1ca70fb5a73e6bc1c83bfb6599384b1445`. All ranges use ELF virtual
addresses and exclusive ends.

**One previously unmatched direct callee now matches all 1,594 bytes after
placement.** The change removes 17 instruction-byte differences in the
[earlier split](../RE-009-i3923-abci-rebuild-mixed-split/README.md). No
register substitution, instruction reordering, branch mask or body trimming
enters this comparison.

| Complete function at 0x4de4a60 | Raw ET_REL | Outside 19 RELAs | Placed, no masks |
| --- | ---: | ---: | ---: |
| Prior compiler.bin, rechecked | 1,506/1,594 | 1,501/1,518 | 1,577/1,594 |
| Two fresh Rust builds | 1,523/1,594 | 1,518/1,518 | 1,594/1,594 |

## Scope and overlap

The [primary](../RE-009-i3923-apply-block-emulation-115/README.md) and
[monitored](../RE-009-node115-abci-fast-application/README.md) packets
establish apply behavior with external split hooks. The
[retention wrappers](../RE-009-i3923-abci-rebuild-retention-wrapper/README.md)
and [tree helper](../RE-009-i3923-abci-rebuild-tree-split-closure/README.md)
cover other extents. The earlier paired packets cover Pc writers and Locus
dispatch tables. Intervening #3923 Rayon work addresses other functions.

The [live overlap scan](overlap.json) at
`724f3d16415d4a506ae8443035b59711a1751aa5` checked the root and 1,144
referenced shards, 131,752 node rows including 2,851 ABCI rows. For each
interval it selected rows with start below the interval end and end above
its start. No row intersects either apply function or this callee. No
registered source body has the new object body hash. The registry digest
covers each file's relative path, NUL and binary SHA-256 in root then shard
order. Replay uses no current branch or mutable registry count.

The seed list is empty. The [double claims](../RE-001-node115-function-owners/double-claims.tsv)
include both foundation and abci. The v2 ABCI inventory dropped this lead
on alloc-only Location evidence. The compiled body adds map selection and
two demotions around the library operations. [candidate.json](candidate.json)
proposes the same first-party foundation allocation as the
[outlined-search sibling](../RE-009-node115-abci-history-split-off/README.md)
at 0x4de5ad0. This is an ownership inference. Count the callee once, with
no new ABCI row, no duplicate helper or caller credit, and no gate change.

## Observed call path

| Apply FDE | Guard | Direct call | Engine | Result and cutoff relative to RSP |
| --- | --- | --- | --- | --- |
| 0x5a04e40..0x5a065f8 | 0x5a0580d | 0x5a0584e | R12 | +0x98, +0xd8 |
| 0x5a06600..0x5a07eb6 | 0x5a07039 | 0x5a0707c | R15 | +0xa8, +0xf0 |

Both test the tag at +0, read the watermark at +8, increment and select
all ones on wrap. RSI points at engine+0x3e0, RDX at the cutoff and RDI at
the output. Both direct calls resolve to [0x4de4a60,0x4de509a), file offset
0x4de3a60, FDE 0x12fb1cc, CIE 0x103d604, LSDA 0x3799b0. Capstone decodes
356 instructions. The comparison includes cold code and landing pads.

On the ring path 0x4de4b48 tests the first key of the wrapped slice.
The two searches use unsigned comparisons at 0x4de4b6e and 0x4de4c6e.
Keys equal to the cutoff go into the returned suffix. The original allocation
and head survive, with its new length at +24. The suffix starts at head zero.
At maximum watermark a maximum key therefore survives. For capacity 5,
head 3, keys 5, 10, 15 and watermark 9, the interpreted calls allocate 80
bytes and copy 40 each from offsets 160 and 0. Watermark 10 returns only 15.
On the tree path, comparisons at 0x4de4bbf and 0x4de4d92 separately demote
halves with up to 31 rows. Names and the opaque 32-byte value type are inferred.

## Implementation and comparison

[split.rs](split.rs) specializes the MIT map for u64 keys and 32-byte values.
[partition.rs](partition.rs) moves the earlier two-slice search into its own
one-unit rlib. The main crate uses eight units and cross-crate ThinLTO.
A four-unit single-crate trial still differed in the order of the three
zero writes at +0x537. The separate build fixes both the earlier RSI/RDI
allocation and zero-write ordering. The compilation context is a witness,
not a recovered Cargo graph. No dependencies are fetched.

[collect.sh](collect.sh) captures rustc's post-LTO object inputs at the linker
boundary without linking a probe executable. The verifier compares two clean
serial builds, complete STT_FUNC sections, symbols, RELAs and frames.
[compiler.bin](compiler.bin) is unmodified compiler output. Placement uses
the previous packet's fixed destination map and binding checks for three
PC32, eight PLT32 and eight GOTPCREL fields, all four bytes with addend
−4. It encodes destination −4 − field VA, using the GOT slot or PLT entry
when applicable. [placed.bin](placed.bin) comes from those computations.
The destination map is target-derived, so this measures agreement at known
placements. It does not predict a complete link layout. Panic data, both
Location records, GOT pointees, imports and direct symbol roles are checked.

The 57-byte LSDA with eight call-site entries matches. The two collectors
share a cleanup pad at +1505. The iterator calls use +1539 and +1510.
The object FDE has four extra terminal DW_CFA_nop bytes. After accounting
for this padding, the length, CIE back-reference, PC and LSDA displacement
are placed and the 84-byte target FDE matches. CIE comparison resolves
the personality by name using the repository binding to 0x5cad7b0.

## Evidence

Change types: non-ui

Test results: [validation.log](validation.log) records the actual commands,
tools and results. From the repository root on Linux x86-64 with rustc and
rustfmt 1.95.0, LLVM 22.1.2, Python 3.14.10 and Capstone 5.0.7, run

```sh
set -e
p=research/work-items/RE-009-node115-i3923-step2-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --check --edition 2024 --config skip_children=true "$p"/{cases,partition,split}.rs
python3 -B "$p/replay.py"
cmp -n 1594 -i 0:0x4de3a60 "$p/placed.bin" artifacts/node/115/hl-node
```

Proof of change: [records.json](records.json) gives raw and placed difference
offsets, input hashes, full caller instruction slices, callee comparisons,
relocations, unwind data and sample traces. All 1,518 fixed-byte low-bit
flips, 76 displacement flips, 19 omitted fields, three extent changes and
nine constant corruptions are rejected. Each CIE, CFA and LSDA byte is
perturbed separately in the decoded comparison.

Runtime logs: [ring.py](ring.py) uses the repository's Python x86 interpreter
from each guard to the return PC or absent-tag bypass. Only malloc and memcpy
are modeled on these paths. [cases.rs](cases.rs) runs independent Rust with
the system test allocator. Each caller agrees on 700 present cases, including
499 physically wrapped rings and 237 with two nonempty copies. The absent
tag skips the call in each interpreter run. Each comparison covers 1,422,800
bytes of capacities, slice lengths and ordered rows before and after splitting.
An inclusive Rust predicate changes 333 cases per caller. Reversing the
slice choice in a decoder overlay changes the lower count from three to two.
Both earlier Rust boundary tests pass against the new specialization.

## Limits

The ring interpretation visits 183 of 356 split instructions. Tree behavior
is tested in Rust and compared as compiled code. Allocator behavior, failure
and unwind execution, full apply bodies and authenticated state replay remain
open. Same-build split-length, collector and map-drop bodies match outside
their own RELAs. Node split at 0x4ca3ca0 measures 2,923 versus 2,267 bytes
and dying_next at 0x51e06d0 measures 958 versus 938. Their bindings give
no recursive identity credit. A next check is to retain the matched parent
while reproducing the latter helper in the same build. No node or visor ran.
No remote checks, submission, shared registrations or source edits. The
coordinator handles repository-wide validation.

## Independent placement check

After the main replay, run the additional check from the repository root.

```sh
python3 -B "$p/placement.py"
```

[placement.py](placement.py) rebuilds the Rust split, verifies the target
digest, then blanks all 1,594 target bytes in memory before selecting
destinations. Sixteen fields follow the
[outlined split](../RE-009-node115-abci-history-split-off/README.md)
at 0x4de5ad0. For the two collector calls, the distinct
[40-byte insertion](../RE-001-node115-alt-l1map-insert/README.md)
at 0x4dce8b0 selects 0x5b9b710 via the call at 0x4dce979. Its target
is one of three complete functions matching the compiler collector
outside its RELAs and using the sibling's iterator at all five calls.

The last field calls the map destructor. Of 603 indexed 171-byte functions,
63 match the compiler destructor outside the two fields. Ten also call
the same iterator. Nine have a direct caller elsewhere in the node, with
each witness decoded from its own FDE start. This leaves 0x4dfc890.
Selection assumes the otherwise unreferenced copy belongs to this split
and that the insertion and split use the same collector specialization.
This is specific to the observed #115 layout. Whole-link prediction and
helper equivalence remain open.

[placement.log](placement.log) records the predicted body hash before the
target is read back. All 1,594 bytes agree, including the 19 fields.
The nine other destructor choices and both alternative collectors at
each site fail. The [optional placed candidate](placed-candidate.json)
retains the original unplaced row as its prior candidate. Count one
foundation interval only. This adds no helper or ABCI coverage.
