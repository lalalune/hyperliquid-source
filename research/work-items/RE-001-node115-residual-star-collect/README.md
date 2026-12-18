# RE-001 #3929 — collecting the userStarState rows

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 43381b3b55737cde2159fc460db5d531d1e59b61. Static analysis only.
This packet measures the two collectors between the query and its row mapper.
Both are empty-attribution rows in RE-001-node115-fde-residual-ledger-s3.
The query name follows RE-001-i11361-w11n41-star-row. That packet compared
the mapper at 0x2f19330 and left both collectors open.

## Reproduce

From the repository root on Linux with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, rustc 1.95.0 (59807616e, LLVM 22.1.2) and binutils, run

```sh
p=research/work-items/RE-001-node115-residual-star-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/check.py"
objdump -d -Mintel --start-address=0x2eed140 --stop-address=0x2eed37b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2eed750 --stop-address=0x2eed886 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2eea080 --stop-address=0x2eea236 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2f19330 --stop-address=0x2f19518 artifacts/node/115/hl-node
```

The check compiles independently authored MIT Rust and reads relocatable
objects only. It uses the existing MIT jem_abi probe from
RE-002-i3929-sysroot-btree-fromiter-census. There is no Cargo dependency graph.
The exact rustc commands are in build() in check.py. Edition 2021, opt-level 3,
overflow checks enabled, rows rlib with embedded bitcode and the collector
with ThinLTO, 16 codegen units. All build output is temporary under work/.
Two clean builds must agree on the measured code, relocations, controls and
exception records. For initial registration the additional command was
`python3 "$p/check.py" --register` followed by staging the packet and
`make catalogue`. Ordinary replay leaves tracked files unchanged.

## Observations

Coordinates are ELF VAs with exclusive ends. File offsets in .text equal
VA minus 0x1000. The check verifies the ELF digest, section mapping,
decoded FDEs, complete object symbols and incoming E8 calls. comparison.json
retains caller records, target instruction bytes for the incoming edges,
hashes, raw difference offsets, object symbols, operand fields and destinations.
bodies.bin contains the two unmodified object bodies in table order.

| #115 extent | FDE bytes | raw equal | relocation fields | equal outside fields |
| --- | ---: | ---: | ---: | ---: |
| 0x2eed140..0x2eed37b | 571 | 535 | 10 x 4 | 531/531 |
| 0x2eed750..0x2eed886 | 310 | 275 | 10 x 4 | 270/270 |

Both calls at 0x2a53d5e and 0x2a53ec3 in 0x2a53be0 reach 0x2eed750.
Its call at 0x2eed773 reaches 0x2eed140. The inner loop advances by
0x510, calls 0x2f19330 at 0x2eed19e and 0x2eed25b, and skips rows whose
first word is 0x8000000000000000. The first retained item allocates
0x80 bytes for four 32-byte rows. Growth at 0x2eed298 requests one more
with alignment 8 and stride 32. The empty path writes (0,8,0).

The outer body tests lengths 2 and 21 for sorting, calls 0x2eea080, then
compares the new length against 64. The larger path transfers a stride-32
iterator into 0x2f08310 and writes the high-bit marker. The smaller path
sets head to zero and calls 0x2ee0c00 with second argument zero. At
0x2eea0ec the adjacent string lengths are compared. After bcmp at
0x2eea107 reports equality, the exchanges at 0x2eea111..0x2eea13d
include the final eight-byte field and the superseded allocation is freed.

## Interpretation and comparison

The outer body fits foundation's hybrid L1Map FromIterator implementation.
The 64-row cutoff and deque shrink agree with the native representation
modeled in src/node115-base/src/l1_map.rs. Stable key sorting and swapping
duplicates before removal retain the last value. The 438-byte dedup_by
helper independently qualifies with that swap. Without a swap the initial
probe produced a 278-byte helper. The inner collector is rust-alloc
Vec SpecFromIter. The registration allocates it to foundation as a dependency.
No info-api implementation credit is added.

A separate rlib also instantiates the generic string-key sort. Omitting that
instantiation makes the call to driftsort_main direct and shortens the outer
function to 309 bytes. Keeping the FromIterator pointer observable prevents
elision of the return pointer. These choices describe a probe build. The
original crate graph, flags, field names and value types are unknown.
Record and State are layout stand-ins. The bool and byte do not establish
the meaning or valid range of the two-byte field.

The only masked bytes are four-byte object R_X86_64_PLT32 or
R_X86_64_GOTPCREL relocations with addend -4. The verifier independently
decodes every target displacement and checks the specified destination.
It checks relative slots, imported symbol names and the _Unwind_Resume
PLT binding. Each one-bit mutation of a relocation field, selected other
bytes and a one-byte truncation must fail. No linked placement is inferred.
Of 881 bytes, 810 agree raw and 801/801 agree outside the fields.
Zero whole raw matches, two relocation-qualified matches.

The helper controls in comparison.json qualify at 0x2eea080 (dedup),
0x2ef3770 (reserve), 0x2ee78a0 and 0x2eee220 (Vec cleanup), 0x2eee300
(deque cleanup), 0x2ee0c00 (shrink), 0x2eda320 (insertion sort),
0x455ada0 (deque search) and 0x35bea90 (tree search). They receive no
additional registration or byte credit. A named comparison function
initially produced a 297-byte insertion sort, even though the same build
contained a different 300-byte specialization. Its caller LSDA differed
at offsets 23 and 25 (e8/1f versus fc/0b). Using a shared generic sort
with an inline key comparison reproduces the 300-byte helper actually
referenced by the outer object and removes both LSDA differences.

Both exception tables agree in full (32 and 36 bytes). CFI agrees after
excluding linked CIE, PC and LSDA pointer fields and accounting for four
additional trailing DW_CFA_nop bytes in the inner target FDE. The caller's
CFI needs no padding adjustment. Raw records are in comparison.json.

## Remaining gaps

The mapper at 0x2f19330 is 488 bytes versus 617 in this build. The
BTreeMap constructor at 0x2f08310 is 358 versus 357. They remain mismatches
even though the call destinations agree with the expected roles. The sort
GOT slot 0x64e8b70 resolves to 0x2eee620. Its implementation, transitive
helpers, allocator, external library behavior, original data and vtables,
personality and CIE identity, linked relocations, complete unwind graph and
whole ELF are outside this claim. No gate or component denominator changes.
Next test the mapper with the tree search kept out of line and check its
single-byte sentinel store separately from the two-byte success store.
