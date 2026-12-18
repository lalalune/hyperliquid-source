# RE-009 #3923 | History conversion at 0x23adf90, 0x2373100 and 0x237aad0

Component abci, Linux x86-64 node #115, ELF virtual addresses.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference bbb4b1cf3f plus the sibling history entry and insert probes.
Static analysis only. Three new rust-alloc windows (2,352 bytes). The rust-core cleanup at
0x1c59ef0 is already registered by node115-p02-state-drop-1c59ef0.
Its comparison below receives no additional credit. No gate change.

## Observations

The call at 0x2754daf in the record copy at 0x2754c70 reaches
[insert](../RE-009-node115-abci-history-insert-frame/README.md).
Its promotion call at 0x2dbe7ac reaches the complete .text FDE
[0x23adf90, 0x23ae139). Both rel32 instructions are in [compiled.json](compiled.json).
The body moves a 32-byte input to the stack and calls 0x237aad0.
It branches on the resulting count.

| Count | Evidence |
|---|---|
| 0 | 0x23adfc6 tests rsi. The branch to 0x23ae08d clears output words 0 and 2 and frees nonzero capacity at 80 bytes per slot. |
| 1 | 0x23adfde compares with 1. Fallthrough skips both sort calls. |
| 2 through 20 | Below 0x15 at 0x23ae0cd, call 0x26c7ff0 with edx = 1. |
| 21 and up | 0x23ae0d1 takes the unsigned branch. 0x23ae0fe calls through 0x64e5618, resolved to 0x36feda0. |

The nonempty paths request 0x380 bytes and initialize a node with the
short at +0x37a cleared. The end pointer uses count times 80 at
0x23ae032. The call at 0x23ae075 passes a root, iterator and length
to 0x1ce5a90. The two unwind paths call 0x242c5e0 for vector cleanup.

## Interpretation and comparison

[up.rs](up.rs) models the 72-byte value and makes a pair push and
collection reachable across a crate boundary. [convert.rs](convert.rs)
collects the deque into a BTreeMap with u64 keys, using the existing
round-outcome allocator probe. The codegen and type choices are
hypotheses. Equal-layout domain types may give the same code.

Two builds agree on the complete FromIterator symbol, code and RELA
records. [bodies.bin](bodies.bin) starts with its unlinked bytes.
380/425 bytes agree raw and 377/377 agree outside twelve four-byte
PLT32 or GOTPCREL fields with addend -4. The verifier decodes every
destination independently. It checks GOT RELATIVE entries, the unwind
PLT import and direct callee roles. No vtable or literal access observed.
It resolves personality, function and LSDA references in the CIE and FDE
at 0x103d604 and 0x1103960. Frame programs and all 48 LSDA bytes
at 0x216b7c agree.

Insertion sort 0x26c7ff0 matches raw (272 bytes). Vec destruction
0x242c5e0 matches outside RELA (168/168). Both already have windows
and receive no credit here. The latter calls 0x22fbda0, reproduced
[separately](../RE-009-node115-abci-history-pair-cleanup/README.md).
This build emits a shorter pair drop. The driftsort GOT binding checks
the symbol role and slot destination only. SpecFromIter at 0x237aad0
and bulk_push at 0x1ce5a90 in that build have unequal extents (621 vs 1,108 and
4,442 vs 2,282 respectively). Their hashes are recorded without
aligned comparison. Linked placement, transitive helper equivalence,
original crate organization and the whole component remain open.

## Collecting both iterator types

[collect.rs](collect.rs) adapts the MIT probe from
[RE-002 ring rows](../RE-002-node115-alloc-ring-row-units/README.md)
at dcccab2f81 to the history value. It uses an out-of-line destructor
with an opaque, potentially unwinding release call. This models the call
boundary only. The 72-byte value starts with an Option<u64> layout
representative. Two other vector users keep the reserve routine shared.

| Input to Vec::from_iter | Complete FDE and STT_FUNC | Raw equal | Outside RELA | FDE and LSDA addresses |
|---|---|---:|---:|---|
| BTreeMap iterator | 0x2373100..0x2373433 | 738/819 | 727/727 | 0x10fe204 and 0x213ab4 |
| VecDeque iterator | 0x237aad0..0x237af24 | 1054/1108 | 1052/1052 | 0x10fedc0 and 0x214190 |

Insert at 0x2dbe6fe and pop at 0x2dd0277 both call the tree collector.
It reads length at +0x40, compares the discriminant against 2 at
0x2373276, advances by 80 at 0x23732bb and supplies size 80 to reserve
at 0x2373347. Calls to 0x24817d0, 0x24344c0 and 0x22ffd20 distinguish
the iterator, guard and partial vector cleanup paths. Promotion calls
the ring collector at 0x23adfbc. Length comes from +0x18. The first
slice loop at 0x237abd0 copies 80 bytes at a time. The second has a
remainder loop at 0x237ac80 and advances by 320 per four rows at
0x237acf0..0x237ae17. Both collectors bound count by floor(isize::MAX/80).

Both builds agree on the two full symbols and their 23 and 14 four-byte
fields. The verifier strips ThinLTO .llvm suffixes from recorded helper
names after object lookup. It checks all destinations, frame programs
and the 96- and 40-byte LSDAs respectively. These bodies follow the
promotion symbol in bodies.bin. With the cleanup below, four selected bodies total 2,436
bytes, all relocation-qualified, none raw equal.

The same-build iterator and guard drops qualify outside their own RELA
fields. The equal-length dying_next (0x2443690) and Vec drop (0x22ffd20)
differ. The value drop (6 vs 216), reserve (117 vs 142) and deque drop
(294 vs 262) differ in extent. See collection_helpers in compiled.json.
The [iterator packet](../RE-009-node115-abci-history-iterator-cleanup/README.md)
reproduces the value drop at 0x24398e0 independently. No additional
helper credit or single-build closure claimed.

## Tree collector allocation path

The growth experiment keeps the same 819-byte collector and follows
its reserve relocation to 0x231e050 and the latter's direct call at
0x231e0af to 0x231dc90. Both full STT_FUNC bodies match the corresponding
FDEs. Reserve has 130/142 raw equal and 130/130 outside three fields.
finish_grow has 217/233 raw equal and 217/217 outside four fields.
The growth records retain object bytes, both builds' agreed symbols,
field lists and decoded destinations. Both helpers have a zR CIE, no
LSDA, and equal frame programs at 0xcff7d4 and 0xcff6c0 respectively.

At 0x231e05a a zero element size reaches the error path. Addition
overflow at 0x231e06a reaches the same path. The capacity is the
maximum of twice the old capacity, requested length and a floor of
8 for one-byte elements, 4 for other sizes through 1024 or 1 above
1024. At 0x231dca4 the multiplication and subsequent comparison with
2^63 minus alignment bound the allocation. The old capacity selects
allocation or reallocation. Both paths compare alignment with 16
and the new size. GOT slots 0x64df580, 0x64df588, 0x64df590 and
0x64df480 resolve to 0x635a790, 0x635a7a0, 0x63577f0 and 0x6355830.
These bindings use the allocator identities in
[RE-002 vector linkage](../RE-002-node115-alloc-vector-link/README.md).

The verifier uses the collection flags below and substitutes
[growth.rs](growth.rs), an adaptation of the same MIT allocation
probe with explicit realloc and rallocx calls. Three additional
Vec::reserve references constrain the shared generic. Removing the
64-aligned type yields a 206-byte finish_grow. Removing either the
zero-sized type or the 1,028-byte array yields a 129-byte reserve.
These types explain code generation and are not inferred history
fields. This build tests the tree path only. The original collection
build and its failures remain in the record. No new allocator credit
or claim about allocator internals.

## Sorted iterator cleanup

The same three-unit build produces an 84-byte DedupSortedIter drop at
[0x1c59ef0, 0x1c59f44). The FDE at 0x10a6000 and 28-byte LSDA at
0x1bfcf4 agree under the frame checks above. It has 69 raw equal bytes
and all 64 outside five fields agree. The bulk_push cleanup at 0x1ce6365
calls it. The two paths share the same vector iterator drop (0x2823a70)
and pending value drop (0x1c5f0d0) as direct calls from bulk_push at
0x1ce61a4 and 0x1ce61ba. The vector iterator drop qualifies outside RELA
in this build and already has coverage. The value drop is represented
by the same six-byte release stub mentioned above. The probe does not
reproduce the distinct placement of that drop compared with 0x24398e0.
Neither callee is registered here.

## Reproduce

From repository root with Python 3.12, Capstone 5.0.7 and rustc 1.95.0.
The verifier uses temporary directories under work/. Both crates use
`rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes -Awarnings`.
The library adds `--crate-type=rlib --crate-name=up`. The consumer adds
`-Ccodegen-units=16 -Clto=thin --extern up=<rlib> -Cllvm-args=-inline-threshold=175 --emit=obj`.
The separate collection probe adds `-Clto=thin -Ccodegen-units=3 --crate-name=p
-Csymbol-mangling-version=v0 --target=x86_64-unknown-linux-gnu --emit=obj`
to the common flags. No Cargo dependencies or captured execution.

```sh
D=research/work-items/RE-009-node115-abci-history-promote
python3 -B "$D/verify.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records the positive build, default inlining
(477 bytes) and a narrower 72-byte pair (432 bytes). Both alternatives
fail. Opcode and count/branch changes fail comparison. Each displacement
mutation survives masking and changes the decoded destination.
Reducing the value by eight bytes rejects both collectors. Replacing
the marker by two plain words rejects only the tree collector, so the
ring body cannot discriminate these equal-width types. Changing either
capacity bound fails. The [bulk comparison](../RE-009-node115-abci-history-bulk/README.md)
checks 0x1ce5a90 separately. Next isolate the 0x24fed70 deque drop
in the same build as the ring collector.
