# RE-002 #11390 · VecDeque destructor for batches of 632-byte rows

Foundation, dependency `rust-alloc`. Reference and source base
`e558ef9e57044b574eaedf34351c5647cdc0fb97`. Static comparison with
Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses with exclusive ends.

## Result

The complete `0x2501790..0x2501a87` FDE matches a 759-byte compiler
function for `<VecDeque<Batch> as Drop>::drop`. All 751 bytes outside
two relocations agree, also 751 raw bytes. The two loads of r14 use
one object symbol, `_rjem_sdallocx`, with R_X86_64_GOTPCREL fields at
offsets 143 and 470, width 4 and addend -4. Both node displacements
resolve to slot `0x64df4a0`, pointing at the registered 165-byte
`_rjem_sdallocx` window at `0x635de30`. The CIE, unwind program,
extent and absence of LSDA agree. The object bytes in
[bodies.bin](bodies.bin) retain zero fields. With observed GOT placement,
all 759 bytes agree. Only this deque destructor receives new credit.

## Observed layout

Two callers independently free the backing array after this method.

| Caller | Call | Outer free through the same slot |
| --- | --- | --- |
| 0x2bde720 | 0x2bdf059 | 0x2bdf073 |
| 0x2c91130 | 0x2c91144 | 0x2c91160 |

The callers shift the allocation count left by five. The callee splits
the occupied range at the end of a ring and iterates two slices. Each
32-byte element has a vector at offset 8 with data pointer at 16 and
length at 24. Both loops multiply its capacity by 632 for deallocation.

Each row has two 288-byte halves beginning at offsets 48 and 336.
Within each half the capacity at +136 is checked against the signed
minimum and zero. The tag at +0 gates a second release, which uses
a signed positive check on the word at +40. Each buffer release scales
the count by 32. The corresponding capacity offsets in a row are
184, 88, 472 and 376 in drop order.

## Reconstruction and limits

[main.rs](main.rs) adapts the allocator and row layout from the
[boxed row probe](../RE-002-node115-p08-order-row-box-drop/README.md).
The existing [BTreeMap iterator study](../RE-009-node115-btree-intoiter-drop/README.md)
describes the other branch of `0x2c91130`. Its signed-branch discrepancy
motivated modeling the nested buffer separately. The original type names
and ownership domain remain unknown.

The outer buffer uses Option of Vec. The inner storage represents the
same ownership states with a signed capacity, pointer and length.
For a positive capacity it returns the original raw parts to Vec on
drop. Empty and absent buffers need no release. This is an explicit
layout model. The branch alone cannot identify the original source type.
The two-variant tags and opaque padding account for offsets checked at
compile time. The exact linker process and runtime behavior remain open.

## Placement and independent check of the other branch

[verify.py](verify.py) verifies the node's R_X86_64_RELATIVE row for
the sdallocx slot and the registered destination digest. It writes
only the two object RELA fields using slot + addend - field address.
The inputs are the object and the observed placements. The result is
compared directly with the node, with no mask. [placed.bin](placed.bin)
starts with this 759-byte function. [records.json](records.json) keeps
separate hashes and raw equality counts for the unplaced and placed
representations.

At `0x2c9116b` the same caller tail-jumps to `0x24842d0`, the
379-byte BTreeMap iterator destructor previously reported with two
different branches. Changing only the retained queue type to
`btree_map::IntoIter<u64, Vec<Row>>` reproduces its entire function
and unwind record. The compiler symbol selected is the Drop method.
The checker excludes its DropGuard copy. [tree.bin](tree.bin) retains
all 379 object bytes, 367 raw equal. The two signed branches now match
at +0xe4 and +0x121. Changing either to an equality check fails.

The same symbol for dying_next at offsets 28 and 91 binds to the
registered 938-byte entry at `0x2441210` using PLT32. Offset 59 uses
the same GOT slot as the deque. This places all 379 bytes exactly at
offset 759 in the comparison file. This second record is corroboration
only. Its existing registration remains unchanged. The local dying_next
body also measures 938 bytes but differs outside its relocation fields,
so transitive identity is unresolved. No helper receives credit.

## Reproduction

Use Rust 1.95.0 with the x86_64-unknown-linux-gnu standard library and
Python with repository dependencies. From repository root run

```sh
p=research/work-items/RE-002-node115-row-deque-drop
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest discover -s tests -p test_row_deque_drop_115.py
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The verifier invokes rustc directly with ThinLTO, 16 codegen units,
opt-level 3, checked overflow and an LLVM import instruction limit of
180. It retains the generated object and uses /usr/bin/true as the
linker. No node or probe executable runs. [offline.log](offline.log)
records two sequential clean builds per type and two negative builds. Using
Option of Vec for both buffers yields 807 bytes. Changing element
width from 32 to 16 retains 759 bytes and fails comparison. Shortening
the frame, flipping one bit at each of the 751 fixed positions and
changing either displacement are independently rejected.
