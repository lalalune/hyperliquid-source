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

The [records](records.json) include the forty field offsets and
destinations of these six functions, complete section hashes,
exception regions and the eleven fixed differences. All six FDE
ranges, CFA programs, CIEs, personalities, raw LSDA bytes, types,
filters and decoded call sites agree. The [compiler records](compiler.json)
retain unplaced code and relocation labels for all 18 functions.
The narrow owner still differs at exactly the
eleven positions from the earlier comparison. Its cursor and saved
exception use r14 and r15 in the opposite order. This verifier
does not exchange the registers or mask the differences.

## Following the parent through cleanup

At 0x594e120 and 0x277ff30, the second call leaves the owner at
offset +0x28. It reaches 0x5953e40 and 0x2780350 respectively. The
first version of this experiment represented both by a single
opaque drop. Its comparison accepted a changed suffix on that
symbol in memory. The unchanged manifest would still have detected
a file edit.

[The new projection](parent.rs) keeps the transaction vector at
byte zero and a parent at byte 24 of a 376-byte header. The
[consensus message model](../RE-008-node115-consensus-identity-batch-18/source/messages.rs)
and [ownership views](../RE-008-node115-consensus-writer-depth/cleanup.rs)
suggest a quorum certificate or a timeout with an optional certificate.
The 13 trailing words of the header stay opaque. The type parameter
keeps the two families of compiler symbols distinct. The explicit
drop on `Middle` preserves the call boundary when LLVM inlines the
header. These are modeling choices. The names and field types are
inferences.

Starting with the two consuming iterator symbols, the build follows
13 local edges per chain, including the relocation to the parent in
another codegen unit. Each edge must refer to its own definition,
including the full ThinLTO suffix when present. A section relocation
must name the corresponding text section. The two compiled parent
bodies are identical. Swapping their symbols is still an error.

| Wide path | #115 entry | Raw equal | Equal outside compiler fields |
| --- | --- | ---: | ---: |
| Parent | 0x2780350 | 417/443 | 415/415 |
| Timeout | 0x277faf0 | 244/272 | 244/244 |
| Optional certificate | 0x27832d0 | 179/187 | 179/179 |
| Timeout rows | 0x277a560 | 31/39 | 31/31 |

The four functions agree in all 869 fixed bytes and 871 of 941 raw
bytes. The frame descriptions, exception data and all 18 field
destinations agree. The parent, timeout and optional certificate
make four references to the same consuming step at 0x2448aa0.
Both timeout paths release the tree through 0x247e180. Each edge in
the four records gives the object field offset, the separate node
field offset and the destination. These checks bind the call sites
of the [registered twin](../../byte-windows/fde-twins-foundation.json)
in this chain without placing any target operands in the object.

### Open comparisons

* The narrow parent is 443 bytes against 411 at 0x5953e40. The
  timeout is 272 against 262 at 0x59532f0. The verifier follows the
  two sets of offsets separately and leaves raw equality unset.
  The optional certificate at 0x5957530 agrees in 40 of 187 raw
  bytes and has a different call frame program. The rows at
  0x594d010 agree in 9 of 39 raw bytes. The earlier consensus
  packets use different build contexts.
* The two map steps and two tree drops are the endpoints of the
  comparison. Each 938-byte step differs at 766 positions outside
  the object fields. Each 849-byte tree drop has 14 differences
  there. No placement or identity is claimed for these helpers.
* The [discovery tests](../../../tests/test_owner_iterator_links_115.py)
  find the compiler edges independently of the verifier's list. They
  reject changing just the symbol suffix and crossing the two
  byte-identical parents without needing the node.

## Separating the lengths

The message layout above suggests 400-byte and 432-byte records for loaded and committed
blocks. Here those names are only a layout hypothesis. The probe
keeps the 352-byte middle in each layout and adds four trailing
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
reject crossing any of the 26 local call edges, changing each of
104 addends, damaging 16 unwind fields, flipping four opcodes and
exchanging the two iterator strides. All mutations use scratch copies.

## Reproduce offline

From the repository root, with Rust 1.95.0 for x86-64 Linux,
Python 3.12 and the pinned input available, run

```sh
p=research/work-items/RE-002-i11390-owner-iterator-links
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
unshare -Urn python3 -B -m unittest discover -s tests -p test_owner_iterator_links_115.py -v
unshare -Urn python3 -B "$p/verify.py"
unshare -Urn python3 -B "$p/verify.py" --rebuild
```

[Offline log](offline.log). The build uses Rust 2021, optimization
level 3, checked overflow, v0 symbols, ThinLTO and 16 codegen units.
Removing the previous LLVM threshold overrides preserved the six
original bodies. A loop rotation limit of two shortened the step to
793 bytes and the tree drop to 833. The default restored both sizes.
The linker is replaced with `true`. Neither compiler output nor the
captured node runs.

## Limits

The node addresses are comparison inputs. The allocator, handle
release, panic and resume implementations remain external. This
experiment does not establish the original Rust types, independent
linking or complete byte identity. No new window or gate is claimed.
The remaining question at 0x594e120 is what source or code generation
context gives the observed register assignment.
