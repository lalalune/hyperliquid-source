# RE-001 #3929 · Destruction of the outer archive map iterator

Foundation allocation, dependency rust-alloc. Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout d5a6896f49c7ed7a44b714426b53f4f2c17cec19.
Static analysis only. Does the empty-attribution S3 row at 0x282b1d0
implement the destructor shared by two different iterator operations?

## Evidence

ELF VAs, ends exclusive. S3 row 30838 covers 0x282b1d0..0x282b3c6.
The comparator decodes the .eh_frame PC range independently and maps
the VA through the ELF load segment. The LSDA is at 0x23e14c.
A .text rel32 scan checked from caller FDE starts finds these calls.

| Caller | Sites | Observations |
| --- | --- | --- |
| 0x1c5c2e0 | 0x1c5c2f2 | advances rdi by 56 before the call |
| 0x22c4f20 | 0x22c4fd2, 0x22c506d | 0x22c5038 and 0x22c504d use 56 for the element size |

The [Peekable drop](../RE-002-node115-rust-core-p02-state-drops/README.md)
and registered node115-coll-w12-22c4f20 Vec specialization both reach
the same alloc function. The root uses the iterator cursor and end at
+8 and +24. It skips the loop when equal and frees the base at +0 only
for nonzero capacity at +16. Each remaining 56-byte row has a hybrid
map at +24. At 0x282b28b negation overflows for the tree niche. This
arm constructs the two ends of a tree iterator and calls 0x2483990.
The other arm splits a wrapped deque into two slices of 88-byte pairs.
It calls 0x24abca0 twice and again on the exceptional path at 0x282b348.
Unwind cleanup at 0x282b38c calls 0x277b6d0 on subsequent rows.
The [outer archive readers](../RE-001-node115-precompile-map-27fb8e0/README.md)
also call that tuple destructor. This supports the archive association.
The precise original key and payload types remain inferred.

## Implementation and comparison

[probe.rs](probe.rs) instantiates the Rust 1.95.0 sysroot iterator over
layout representatives. The callback carriers come from the repository's
[MIT nested map probe](../RE-002-node115-l1map-nested-drops/probe.rs).
The slice and tree paths both call a function at table +32 for the key
and conditionally for a zero-tag value. No table is instantiated or called.

Two builds per configuration produced identical selected objects.
The 16-codegen-unit alloc Vec IntoIter Drop STT_FUNC covers all 502 bytes.
One registered root, zero raw matches, one relocation-qualified match.
454/502 bytes agree raw and 454/454 outside twelve four-byte object
PLT32/GOTPCREL fields with addend -4. [census.json](census.json) gives
every offset, difference, target operand, child symbol, GOT binding,
caller instruction, body hash and unwind record. [bodies.bin](bodies.bin)
contains the untouched positive and negative compiler bodies in that
order. There is no target-derived placement. 0x3d61140 also matches
under the mask, but calls 0x3938810, 0x452d3a0 and 0x3d563e0 instead
of this graph's tree, slice and tuple helpers. It receives no credit.

| Helper | Raw equal in 16-unit build | Role |
| --- | --- | --- |
| 0x277b6d0 | 266/298 | tuple |
| 0x24abca0 | 170/186 | slice |
| 0x24ab500 | 110/118 | pair |
| 0x2483990 | 207/231 | tree iterator |
| 0x2434c60 | 195/209 | tree unwind guard |
| 0x244c1f0 | extent mismatch, 958 vs 938 | dying_next |

The first five agree outside their own fields. The 2-unit build
matches all six including 906/938 raw at dying_next and both navigate.rs
Locations, but its 502-byte root has 74 non-relocation differences.
That root's shifted fields are excluded from destination decoding.
No helpers are registered. For qualified comparisons the LSDA bytes
(including 52 at the root) and CFI programs agree, allowing trailing
zero DW_CFA_nop padding. Tests reject a changed opcode, truncation,
changed LSDA and CFI, and redirection of each masked root operand.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7, GNU binutils and Rust 1.95.0 (LLVM 22.1.2).
The script uses the locked upper-struct-drop-glue harness for
tikv-jemallocator offline, then rustc -O with checked overflow, ThinLTO,
saved objects and a no-op linker. No captured program or probe runs.

```sh
p=research/work-items/RE-001-node115-archive-iter-drops
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x282b1d0 --stop-address=0x282b3c6 artifacts/node/115/hl-node
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --generate to refresh the objects and report, --register to update
the rust-alloc shard, then make catalogue. [offline.log](offline.log)
records the two configurations. The allocator and panic bodies, actual
callback tables, indirect callers, CIE/personality linkage, whole ELF
and full dependency denominator remain open. No gate change. Next
resolve the tail call to the allocator in the other 56-byte iterator
at 0x2824aa0. A 16-unit probe with LLVM import limit 45 yielded 401
bytes against 417, with a call in place of the final tail jump.
