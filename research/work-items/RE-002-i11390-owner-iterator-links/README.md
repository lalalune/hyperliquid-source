# RE-002 #11390 · Connecting the two owning iterators to their row destructors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `foundation`, Rust core and alloc. Base
[c3254860c](https://github.com/lalalune/hyperliquid-source/commit/c3254860c4a3d238dcf5d11aaf12dbe5260265e5).
Addresses are linked ELF virtual addresses. Offsets start at function entry.

## What distinguishes the two 304-byte drops?

The [row comparison](../RE-001-i3929-row-stride-registers/README.md)
reproduced the two owners separately from their callers. It found
eleven differing register bytes at 0x594e120. The registered iterator
comparisons use representative element drops. A separate question
is whether one Rust build can reproduce the iterator and owner
together, down to the vector it destroys when the middle field
unwinds.

[verify.py](verify.py) retains the two consuming iterators in the
same build as the owners. Starting at each iterator's Drop symbol,
it follows the normal and exceptional element calls to the exact same
compiler symbol, including its ThinLTO suffix. It then follows the
owner's cleanup relocation to the vector drop in that object. A
different symbol with an identical body does not satisfy these checks.
The node side decodes each destination independently. No displacement
from the capture is written into a compiler body.

| Role | Node VA | Raw equal | Equal outside compiler fields | Unwind |
| --- | --- | ---: | ---: | --- |
| Iterator, 400-byte elements | 0x59ce170 | 174/194 | 170/170 | equal |
| Owner, 8-byte rows | 0x594e120 | 268/304 | 257/268 | equal |
| Vector of 8-byte rows | 0x59556b0 | 225/240 | 220/220 | equal |
| Iterator, 432-byte elements | 0x2824570 | 170/194 | 170/170 | equal |
| Owner, 40-byte rows | 0x277ff30 | 270/304 | 268/268 | equal |
| Vector of 40-byte rows | 0x2776e90 | 236/256 | 236/236 | equal |

Each iterator calls its owner at +0x40 and +0x8f. The first call's
exception entry leads to +0x78. The second is inside the region
beginning at +0x85 with action 1. Both owners call the middle drop at
+0x28. On failure, the narrow owner enters +0xb0 and calls its vector
drop at +0xbd. The wide owner enters +0xb6 and calls at +0xc3.
The vector cleanup and ordinary handle release load the same slow
slot, 0x64e4cb8, whose loader destination is 0x5a8e7c0.

The [records](records.json) give the forty field offsets and
destinations, complete section hashes, exception regions and every
remaining fixed difference. All six FDE ranges, CFA programs, CIEs,
personalities, raw LSDA bytes, types, filters and decoded call sites
agree. The [compiler records](compiler.json) retain unplaced code
and relocations. The narrow owner still differs at exactly the
eleven positions from the earlier comparison. Its cursor and saved
exception use r14 and r15 in the opposite order. This verifier
does not exchange the registers or mask the differences.

## Separating the lengths

The [consensus message model](../RE-008-node115-consensus-identity-batch-18/source/messages.rs)
suggests 400-byte and 432-byte records for loaded and committed
blocks. Here those names are only a layout hypothesis. The probe
keeps the previous opaque 352-byte middle and adds four trailing
words to the wide owner. Its inner rows also have four words
before the handle. The two changes have distinct effects.

* The iterator advances by 400 or 432 on both paths and scales both
  deallocations accordingly. The count multiplier at +0x1d inverts
  25 or 27 after division by 16. Removing the tail changes only the
  wide iterator's unplaced body, which then equals the narrow one.
* Removing only the row prefix retains the 432-byte iteration step.
  The wide owner and its vector cleanup now reproduce the two
  narrow bodies instead.

Both controls compile the original drop logic. The checks also
reject crossing any of the six local call edges, changing any
relocation addend, damaging either unwind program in each record or
exchanging iterator strides. All mutations use scratch copies.

## Reproduce offline

From the repository root, with Rust 1.95.0 for x86-64 Linux,
Python 3.12 and the pinned input available, run

```sh
p=research/work-items/RE-002-i11390-owner-iterator-links
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
unshare -Urn python3 -B "$p/verify.py"
unshare -Urn python3 -B "$p/verify.py" --rebuild
```

[Offline log](offline.log). The rebuild uses the original probe's
edition 2021, optimization level 3, checked overflow, v0 mangling,
ThinLTO, 16 codegen units and loop rotation header limit two. The
inline threshold is 225. At 450 the narrow iterator's drop contained
an inlined owner path and grew to 542 bytes in a preliminary probe.
The linker is replaced with `true`. Neither compiler output nor
the captured node is executed.

## Limits

This verifies the local edges in a structural model. The middle
drop is opaque and has two distinct target destinations, 0x5953e40
and 0x2780350. The allocator, handle release, panic and resume
implementations remain external. The node addresses are comparison
inputs. This does not establish the original Rust types, independent
linking or complete byte identity. No new window or gate is claimed.
The remaining question at 0x594e120 is what source or code generation
context gives the observed register assignment.
