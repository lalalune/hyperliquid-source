# RE-001 #3929 · ABCI buffered BLAKE3 leaf constructors

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference b3cb0dcbab. Static comparison of the first five 552-byte
empty-attribution S3 entries in this family. No gate change.

## Observations and attribution

ELF virtual addresses with exclusive ends. The table shows one checked
descriptor per function. The visitor and constructor occupy +24 and
+32, after size and alignment at +8 and +16. Arrows indicate a six-byte
indirect jump through a RELATIVE slot. census.json also lists all 79
RELATIVE slots with one of these five constructor addends.

| S3 | Constructor FDE | Descriptor | Size / align | Visitor | Constructor entry |
|---:|---|---|---|---|---|
|1|0x14193f0..0x1419618|0x63fd958|1 / 1|0x1419620|direct|
|3|0x14196d0..0x14198f8|0x642e330|8 / 8|0x14199b0|direct|
|6|0x1419a60..0x1419c88|0x6484808|4 / 4|0x4305830 → 0x1419c90|0x4305820 via 0x64df4e0|
|9|0x1419df0..0x141a018|0x649cab0|0 / 1|0x4d3f7f0|direct|
|10|0x141a020..0x141a248|0x6476f30|4 / 4|0x150d550 → 0x141bdb0|0x150d540 via 0x64df4f8|

The descriptor pairings connect the constructors to the 1, 8 and
4-byte ABCI writers, the zero-width key visitor and the date visitor.
See the [buffered leaves](../RE-001-node115-abci-buffered-leaves/)
and [VTG root](../RE-009-node115-vtg-record-root/) studies. The ABCI
assignment follows these root visitors. Storage also uses this layout
as documented in the [buffer study](../RE-009-i3910-a-leaf-buffer/).
There is no second registration for storage. The selected descriptors
are examples. They do not constrain all values using each constructor.

At 0x14193fe the first allocation takes 0x798 bytes. 0x1419415 calls
through 0x64df488 to 0x160bee0, the BLAKE3 platform detector. The loads
at 0x1419420 and 0x141942f read the two halves of the 32-byte IV at
0x457ae0. The second allocation at 0x141947b takes 32768 bytes. The
stores from 0x141950f set capacity, pointer, zero length and a clear
BufWriter panic flag. 0x14195bb stores the box pointer at +8 and
0x14195c9 stores the high-bit-only leaf tag. The null returns take
different paths via 0x64df490 and 0x64df498. The landing pad frees the
outer allocation through 0x64df4a0 before the call to _Unwind_Resume.

## Implementation and comparison

probe.rs uses the existing SnapshotRoot enum from src/node115-db,
BufWriter and BLAKE3 1.7.0 with tikv-jemallocator 0.6.0. The control
uses SnapshotRoot::buffered_leaf with Box::new. It emits 492 bytes,
allocates the buffer first and copies into the box. Reserving the box
first with Box::new_uninit and initializing it via Box::write emits
552 bytes and gives the observed unwind order. This establishes a
matching construction, leaving the original allocation syntax unknown.

Two builds agree on all retained probe and BLAKE3 objects. One unique
unlinked STT_FUNC is stored once at offset zero in bodies.bin. Exactly
five full .text FDEs match. Each has 516/552 bytes raw equal and
516/516 outside nine four-byte RELA fields. All five resolve to identical
destinations, including the IV halves. The PC32 addends are -4 and
+12 against one symbol. The six GOTPCREL calls and PLT32 call have
addend -4. All five 28-byte LSDAs and CFI programs match, excluding
placement, CIE references and trailing zero CFI padding. The checker
rejects truncation, a changed bit at each unmasked byte, each field
redirect, and separate LSDA and CFI mutations. There are zero raw-equal
functions and five relocation-qualified target extents, representing
one distinct implementation. The comparison covers initialization,
not arbitrary writer updates, actual dispatch, allocation failures
inside helpers, linked CIE/personality data or whole-ELF identity.

## Reproduce

At repository root with Linux x86-64, rustc 1.95.0, Python 3.12,
pyelftools 0.33 and the locked dependency cache available, run

```sh
p=research/work-items/RE-001-node115-abci-leaf-constructors
mkdir -p work
python3 -B "$p/census.py" >work/abci-leaf-constructors.log
diff -u "$p/offline.log" work/abci-leaf-constructors.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The script uses the locked RE-010-node115-l1-shared-hash-byte-matches
harness offline, builds with four jobs and keeps ThinLTO objects using
a no-op linker. No node or probe runs. The input hashes, flags, original
mismatch offsets and operand bindings are in census.json. Use --generate
to refresh and --register for register_census_delta and fp-abci, then
make catalogue. Next compare the separate 298-byte constructor at
0x3d5e820 that calls BufWriter::with_capacity out of line.
