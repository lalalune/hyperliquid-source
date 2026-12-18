# RE-001 #3906 · Clearinghouse cleanup and shared nested map drops

Foundation allocation, rust-core dependency, Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e0247d89ff. Static ELF VAs, exclusive ends. Can one Rust enum
explain both storage paths of the cleanup at clearinghouse offset
0x378, and which pair of maps is released through its field at 0x90?

## Observations

At 0x38b433c, the caller passes the second part of a 0x710-byte box
(+0x200) to 0x38fb820, then frees the box. The resulting 0x510-byte
extent agrees with the House model. The parent drops a vector of
32-byte rows, a ring/tree map of 72-byte rows (+0x30), and a byte
buffer (+0x18). It calls 0x38fac80 at +0x60 and 0x38fa700 at +0x148.
Next come a 24-byte-row map at +0x2f8, a tree at +0x4c8, and three
16-byte-row maps at +0x318, +0x338 and +0x358. The indirect call at
0x38fb869 uses r13 loaded from the allocator slot at 0x38fb841.

The [clearinghouse visitor](../RE-001-node115-residual-clearinghouse-visitor/layout.rs)
places kind at +0x378, state at +0x408 and schema at +0x4a0.
In the FDE 0x38fb820..0x38fbbe5, the normal tail jump 0x38fbb10 and
the unwind call 0x38fbbd2 both pass +0x378 to 0x38f67e0. This body
tests word zero against 2^63 using neg/overflow. For that sentinel
it drops two ring/tree layouts at +8 and +0x28 and a tree at +0x58.
Otherwise it reads a pointer at +0x128. It releases two byte buffers,
a 16-byte-row map and a 32-byte-row nested map through that pointer,
then frees 0xb0 bytes. The two inline hash tables use masks at +0x20
and +0x68, with 40 and 48 bytes per vector entry respectively.

Between those tables, 0x38f6ac4 and 0x38f6c2a pass +0x90 to
0x38fc6c0. This gives +0x408 in the parent. That routine skips both
maps for word zero equal to 2^63+1. Each map uses 2^63 for its tree
path. The ring deallocation scales capacity by 22 and 16 respectively.
The tree paths call 0x390e8f0 and 0x3908620. The first tree's unwind
path also drops the second map via 0x38ff4b0.

A separate caller 0x38f1740 computes index times 80 at 0x38f17c5
and passes the row at 0x38f17d0. In 0x38fd330 a byte buffer precedes
a ring/tree at +0x18. The ring calls 0x4590c70 then scales capacity
by 32 on both normal and unwind paths. The tree calls 0x393fa50.
Both destinations also occur in 0x38f67e0. The checker verifies the
same two compiled helper records across both roots. Neither helper
qualifies here (1917 vs 632 bytes and 19 differences outside fields
in 905 bytes respectively). Name models only the storage, with no
claim that the byte buffer holds text or that this row is owned by
the clearinghouse. Its caller is an independent map drop.

## Inference and comparison

This supports MainOrHip3 with an optional StarState-like pair. Compare
[oracle_hip3.rs](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/oracle_hip3.rs)
for the proposed field names. The boxed schema and optional pair in
the drop model differ from that decoder's inline fields. The precise
types of keys, quantities, sets and no-drop bytes remain unresolved.
The trailing 88 bytes in Pair model spacing to the box. Their membership
in the payload is unproven. state.rs and pair.rs use node115-base L1Map,
ordinary Rust drops and the existing allocator ABI model. The outer
context uses the locked fam-a harness's IndexMap 2.7.1, hashbrown
0.15.2 and allocator-api2 stand-in. No linked node or runtime claim.

| Complete FDE | Raw equal | Equal outside fields | Fields |
|---|---:|---:|---:|
| 0x38f67e0..0x38f6c63 | 1019/1155 | 1003/1003 | 38 |
| 0x38fc6c0..0x38fc84c | 373/396 | 368/368 | 7 |
| 0x38fb820..0x38fbbe5 | 854/965 | 845/845 | 30 |
| 0x38fd330..0x38fd40e | 200/222 | 198/198 | 6 |

All four are relocation-qualified, zero fully raw-equal. census.json keeps
target bytes, argument setup and actual object relocation offsets,
types (PC32, PLT32, GOTPCREL), addends (-4) and destinations. Only
those four-byte fields are masked. bodies.bin concatenates raw Rust
objects' function bodies. CFI programs and LSDA bytes agree after
excluding FDE CIE delta, start and LSDA pointer. The checker validates
GOT bindings and the unwind import. Both hashbrown Location suffixes
and line/column pairs (2489/9 and 169/43) agree. Path lengths differ
(75 vs 69). No vtable dispatch observed inside these four ranges.

The 8-unit build matches the parent and 0x38f67e0 together. Both
parent edges to that enum resolve to the same compiled body, checked
by hash, relocation offsets and destinations. The parent also matches
the standalone 0x38ec390, 0x38fea90 and 0x38eed10 helper bodies outside
relocations. Its other seven direct Rust helpers differ in length.
Users and Oracle are partial layout models for the two drops compared
independently by [the p06 packet](../RE-001-i3929-rust-core-p06-userstates-drop/README.md).
The internal fields of these models, Tier and the shapes used in
place of sets have no type-identity claim. The 8-unit pair is 394 bytes. The
separate 2-unit build matches the pair and all three of its direct
Rust helpers outside relocations. The outer build also matches five
direct helper bodies, including both IndexMap cleanups. Its 0x3908620
and 0x393fa50 helpers differ outside operands, and 0x39340c0,
0x4590c70 and 0x390d330 differ in size. See offline.log and census.json.
No helper or twin credit. Transitive callees, helper relocations,
personality, data paths, exact crate graph, integrated layout and ELF
identity remain open. No gate change. Next reconcile the layout of the parent’s margin table with the cleanup calls.

## Reproduce

At repository root on Linux x86-64, with the offline dependencies
and versions in offline.log. The builds use rustc 1.95.0, ThinLTO,
overflow checks, saved objects and a disabled link. No probe runs.
Both builds must reproduce the same records and bytes. The checker
rejects one bit flipped at each position including displacements, a
one-byte shift, truncation and extension. The opt-level 2 control has
the pair's extent and relocation offsets but 17 unmasked differences.
Moving four words past the parent tree changes its offset to +0x4a8.
This retains the parent extent and relocation positions but fails at
offsets 454, 466, 473 and 886 (three loads and the unwind address).
Adding one word before the nested map in Name moves it to +0x20.
The 222-byte control fails at seven unmasked offsets (offline.log).

```sh
p=research/work-items/RE-001-map-cleanup-38f67e0
bash "$p/build.sh" maps-first
bash "$p/build.sh" maps-second
python3 -B "$p/census.py" work/maps-first work/maps-second
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -Mintel -d --start-address=0x38fb820 --stop-address=0x38fbbe5 artifacts/node/115/hl-node
```

Initial generation adds --write to census.py and runs
`python3 -B "$p/register.py"` once before `make catalogue`.
