# RE-001 #3906 | L1Map vector replacement at 0x4dd7d50 and 0x4ddb030

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 1bb7ccbaae, using the MIT
[vector driver and extractor](../RE-001-foundation-insert-2dc17f0/)
from the foundation-3 increment on main. Two new layout comparisons.
No gate change. No captured executable or probe runs.

## Which values are replaced?

ELF VAs [0x4dd7d50, 0x4dd8444), one complete .text FDE. Calls at
0x5584176 and 0x5587286 decode from 0x5582180 and 0x5585290 respectively.
Each passes an output buffer at RSP+0x2e0, map at +0x60, key from the top
of stack in RDX and replacement at +0xb0. [offline.log](offline.log)
retains the call bytes, the operand map, hashes and unwind data.

* 0x4dd7d85 compares the tree length against 32 before demotion.
  At 0x4dd7f51 a ring search precedes a miss and length >= 64 test for
  promotion. The ring row index is shifted by five at 0x4dd8135.
* The tree at 0x4dd8248 uses unsigned qword key ordering. On a hit
  0x4dd828a copies 24 old bytes out before writing 24 replacement bytes
  from R14. At 0x4dd82f1 a miss calls 0x51ee7a0. The None return writes
  the high-bit sentinel at 0x4dd8317. The loop at 0x4dd835d skips zero
  capacity and multiplies nonzero capacity by eight for deallocation.
* Both index errors refer to the same mutable access at
  `base/src/l1_map/entry.rs:64:17`. The Location at 0x649cc08 has the
  same contents and relocated path as the earlier 0x642faf0. The two
  operands here are checked against 0x649cc08 specifically.

## Reproduce from the repository root

```sh
p=research/work-items/RE-001-node115-foundation-vector-insert
out=work/re001-vector-insert
bash "$p/build.sh" "$out"
python3 -B "$p/check.py" "$out" > "$out/replay.log"
cmp "$out/replay.log" "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4dd7d50 --stop-address=0x4dd8444 artifacts/node/115/hl-node
```

[build.sh](build.sh) uses Linux x86-64 rustc 1.95.0, std, the prior
unresolved allocator interface and direct ThinLTO compilation without
Cargo. It applies [borrow.py](../RE-001-foundation-insert-2dc2a60/borrow.py)
to temporary copies of the [map sources](../RE-001-node115-foundation-l1map-insert-calls/src/l1_map/).
The control compiles the prior borrowed vacant path unchanged. Its
1,773 bytes qualify at 0x2dc4cf0, including that function's LSDA.
Forcing inlining of OccupiedEntry::insert into its caller changes when
the vector is loaded. In this instance the occupied bounds failure
loads the two cleanup words from R14 at 0x4dd8391. The control already
has them in registers. This establishes a sufficient compiler choice,
without identifying the original annotation or the application types.

For the eight-byte variant two builds agree on the extracted object code, relocations, source
Locations, helper records, CIE, FDE and LSDA. The 1,780-byte body has
1,701 bytes equal raw and 1,692/1,692 equal outside 22 four-byte RELA
fields (PC32, PLT32 and GOTPCREL, addend -4). All target referents
are pinned. Short, extended and all 1,780 one-byte low-bit mutations
fail, including in the displacements. Both inserts have a 76-byte LSDA that matches. The
CIE agrees excluding its personality reference. FDE range, augmentation
length and CFI agree excluding trailing zero padding (four extra bytes
in the object). Linked unwind addresses remain open.

The ring search at 0x57fa9a0 matches raw over 289 bytes. The collector
at 0x5b73c90 and vacant insertion at 0x51ee7a0 agree outside fields.
0x51df460 has 768 differences outside fields at equal length, and
0x5160330 and 0x57ed940 each exceed the probe by one byte. No helper
or control credit here. Transitive calls, data, allocator, original
source types and whole-ELF identity remain open. Next compare the
dying iterator at 0x51df460 with the other 938-byte implementations.

## Single-byte elements at 0x4ddb030

Two additional builds change only the vector probe from Vec<u64> to
Vec<u8>. At [0x4ddb030, 0x4ddb71c) the tree still uses an unsigned word
comparison (0x4ddb528) and the ring still has 32-byte rows. The drop
loop now passes the capacity directly to the deallocator at 0x4ddb64c.
Both direct calls at 0x5a36dfd and 0x5a36ea1 decode from 0x5a35f50.
The 1,772-byte body has 1,693 bytes equal raw, 1,684/1,684 outside 22
fields with the same rules as above. It also rejects truncation, extension
and all 1,772 single-byte low-bit mutations. Swapping the two candidates
fails both comparisons. The two layouts have distinct collectors,
searches and insertion callees. The element stride does not establish
the original type, including whether the byte container held text.

The second search at 0x57f60d0 is raw-equal to the same 289 bytes,
0x5b8ad60 and 0x51efc30 agree outside fields, and 0x5155810 and
0x57ea250 each exceed the probe by one byte. The same 0x51df460
mismatch remains. The packet registers only the two distinct inserts
(3,552 bytes, 3,394 equal raw, 3,376 equal outside fields). The
1,773-byte earlier control receives no additional credit.
