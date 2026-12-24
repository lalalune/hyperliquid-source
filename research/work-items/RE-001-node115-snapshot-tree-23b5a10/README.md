# RE-001 #3906 · FromIterator and bulk_push for snapshot address rows

Foundation research allocation, rust-alloc and rust-core dependencies. Static Linux x86-64
node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 097a78f57f. Can the address map collector's two tree helpers
be reproduced with the same 80-byte entry layout as the slice destructor?

## Observations

All addresses are ELF VAs. check.py decodes calls from the full parent
FDEs. The [map collector](../RE-001-node115-last-row-2db01c0/) at
0x2daff70 calls [0x23b5a10, 0x23b5bde) at 0x2daffda. The latter
calls [0x1cde9f0, 0x1cdf6dc) at 0x23b5ae5.

The tree collector requests 0x350 bytes at 0x23b5a61 and zeros the
halfword at +0x34e. On the empty path it passes zero length to
[0x2315b70](../RE-001-node115-snapshot-slice-2315b70/) at 0x23b5b16.
Its sort dispatch compares length to 21 at 0x23b5b4a. Short ranges
use 0x26cf880 and longer ones use slot 0x64e5878 resolving to
0x4f39c10. Two cleanup paths call 0x2429a00 with a vector address.

The bulk fill reads the count at +0x34e and indexes child pointers
from +0x350 at 0x1cdea30 and 0x1cdea38. It compares the count to
11 at 0x1cdeeeb. Allocation requests at 0x1cdef07 and 0x1cdef5c
are 0x3b0 and 0x350 bytes. This is consistent with twelve eight-byte
child pointers after the leaf layout. The four panic Locations and
three assertion strings agree with compiler objects. The four path
references resolve to 0x4344f8, ending in alloc/src/collections/btree/node.rs.

The call at 0x1cdf6c7 goes to [0x1c58ed0, 0x1c58f2b). The cleanup
drops the owning iterator at +80 via 0x282b7e0 and tests the word
at +24 against unsigned 0x8000000000000001. Values at or below
the threshold tail-call 0x1c5e2e0 for the pending value. The unwind
path repeats the test and uses an ordinary call before resuming.
Two DedupSortedIter symbols have identical unlinked bodies. The
verifier follows the actual section relocation at +3288 of bulk_push
to select the correct one and checks the existing snapshot-dedup extent and hashes.

## Reconstruction

[rows.rs](rows.rs) and [main.rs](main.rs) adapt the MIT collector and
[TWAP tree probe](../RE-001-node115-twap-tree-23b1160/) with an
address key and the two-niche enum used for snapshot cleanup.
The allocator shim is compile-only. The original Rust identifiers,
variant meanings, compiler partition and upstream crate split remain
unknown. Both profiles instantiate the standard library tree collector.
The slice profile transfers element destruction to a separate function
after setting the vector length to zero. The boxed profile instead
consumes a boxed slice. These callers exercise code generation and are
outside the three comparisons.

| Full extent | Profile | Raw | Outside fields | Fields | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x23b5a10 | slice | 406/462 | 402/402 | 15 | 53 |
| 0x1cde9f0 | boxed | 3158/3308 | 3152/3152 | 39 | 81 |
| 0x1c58ed0 | boxed | 76/91 | 71/71 | 5 | 25 |

Two builds per profile agree. [bodies.bin](bodies.bin) contains the
three unmodified STT_FUNC bodies. [comparison.json](comparison.json)
retains target bytes, source and target hashes, fields, frames and
controls. Only actual four-byte PLT32, GOTPCREL and PC32 fields
with addend -4 are masked. The separate destination check rejects
one-bit changes even in masked operands. Normalized CIE and
CFA programs and all three exception tables agree. Scanning 135,313 FDEs
gives one hit each among 70, four and 124 same-length candidates.
One-byte shifts, truncation, extension and one bit flipped at every
offset fail. The opposite profiles give a 461-byte collector and
2,444 and 3,324-byte bulk fills. Requiring three uses for
constant hoisting in the boxed control yields a 104-byte iterator
drop with two copies of the immediate. The default holds one copy
in r15 across the call and matches both bulk_push and the iterator
drop. No single build claim for the full chain.

The slice profile matches the slice and vector drops, insertion
sort and driftsort outside their operands. Its first vector collector
is 366 versus 377 bytes. Its referenced bulk fill measures 2,444.
The boxed profile matches tree, owning iterator and value cleanup
at 0x2474870, 0x282b7e0 and 0x1c5e2e0 outside fields. Only the two rust-alloc bodies receive new credit. No vtable observed in these bodies. Transitive call
bindings, allocator, panic runtime, unwind placement and integrated
identity remain open. No gate change. Next isolate why the first vector collector
shrinks by 11 bytes in the slice profile.

## Reproduce

Linux x86-64 with rustc 1.95.0, Python 3.12 and Capstone 5.
[build.sh](build.sh) uses edition 2024, ThinLTO, 16 units, overflow
checks and threshold 250. The slice and control profiles set the
constant hoisting minimum to 3. The boxed profile uses the default. Linking is
disabled and no target or probe runs. Start with fresh paths.

```sh
a=research/work-items/RE-001-node115-snapshot-tree-23b5a10
for i in a b; do bash "$a/build.sh" work/finalsnap86$i; done
python3 -B "$a/check.py" work/finalsnap86{a,b} | diff -u "$a/offline.log" -
(cd "$a" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Append --write for regeneration or --register for the rust-alloc
shard. Run make catalogue after registration.
