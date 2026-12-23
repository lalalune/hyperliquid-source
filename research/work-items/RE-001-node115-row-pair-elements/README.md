# RE-001 #3929 · MessagePack sequence elements for bundles and quorum rows

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference f9812cae34. Do three empty-attribution S3 entries belong
to rmp-serde's sequence writer, and do the two 104-byte row loops
use the same element implementation?

## Observations

[check.py](check.py) reads ELF virtual addresses and .text FDEs. Each
caller contains two direct calls to its element, one before the tail
loop and one inside. The add to r15 after the latter gives the stride.

| FDE record | Half-open extent | Caller | Calls | Stride | LSDA |
|---|---|---|---|---:|---|
| 0x1344538 | 0x531d660..0x531dc16 | 0x52af290 | 0x52af349, 0x52af479 | 40 | 0x3a3424 |
| 0x13445a4 | 0x531dc20..0x531e1f9 | 0x529cec0 | 0x529cf79, 0x529d0a9 | 104 | 0x3a3458 |
| 0x1344664 | 0x531ef80..0x531f559 | 0x52e7ff0 | 0x52e80a9, 0x52e81d9 | 104 | 0x3a3510 |

All three bodies have two 0x92 header stores, one for each output
path. The first uses the referenced serializer, the second a buffer
whose successful element count is checked for overflow. The checks
at 0x531d9a2, 0x531df79 and 0x531f2d9 compare eax with u32::MAX.
The taken edges use Location 0x64a46c8, pointing to 0x43ec7e ending
in rmp-serde/src/encode.rs at 525:17. GOT 0x64df520 resolves to
0x1681da0. The checker resolves all five deallocation references in
each body, including the indirect tail jump, through 0x64df4a0 to
0x635de30 and verifies the unwind PLT symbol.

* In the 40-byte row, the key writer at 0x53228f0 receives the
  row address. At 0x531d730 the sequence writer loads a pointer
  at +32. At 0x531d7dc it adds 16 before calling 0x53cad70, whose
  keys are signed_actions, broadcaster and broadcaster_nonce.
  The buffered calls go to 0x53249a0 and 0x53cb060. See the
  [envelope evidence](../RE-001-node115-l1-envelope/README.md).
* In both 104-byte rows, the key writer at 0x5322a70 receives a
  word and the second argument starts at row +8. The corresponding
  value writer at 0x5af8fd0 references h, a and b. Buffered calls
  go to 0x53203a0 and 0x5af89a0. The registered comparison at
  0x5af8fd0 uses HashHardQuorum from the
  [trading state probe](../RE-002-node115-trading-state-encoders/harness/l/src/body.rs).

## Interpretation and comparison

The selected compiler symbols implement SerializeSeq::serialize_element
for rmp-serde 1.3.0 MaybeUnknownLengthCompound. Allocation is foundation,
dependency vendored-crates. [bundle.rs](bundle.rs) models the pointer as
an Arc after a 32-byte key. [quorum.rs](quorum.rs) models the key as
u64 and sizes two collection fields using VecDeque. The element types
of the collections and the signed actions are stand-ins. Neither
record payload is reconstructed here. Both probes introduce a second
distinct row type to keep the common key writer out of line. The
selector requires two calls to the intended derived value serializer.

[build.sh](build.sh) uses the locked TWAP harness with rustc 1.95.0,
ThinLTO, checked overflow, six codegen units, import limit 300 and an
extra LLVM codegenprepare pass. In scratch copies it exposes
FallibleWriter, uses a for loop for sequence collection, keeps
SerializeSeq::serialize_element and dynamic array lengths out of line
and inlines the marker, tuple and a separate instance of the rmp 0.8.14
length writer for tuple headers. These are probe settings. Omitting
the extra pass gives the same lengths but three mismatches outside
relocations per body. The comparison after finish_grow is then a dword
against 1 with the opposite branch polarity. The target uses a byte
against 0 at 0x531db2d, 0x531e109 and 0x531f469.

| Start | Raw equal | Equal outside fields | CFI rows | LSDA bytes |
|---|---:|---:|---:|---:|
| 0x531d660 | 1395/1462 | 1378/1378 | 24 | 52 |
| 0x531dc20 | 1430/1497 | 1413/1413 | 24 | 52 |
| 0x531ef80 | 1432/1497 | 1413/1413 | 24 | 52 |

[objects.bin](objects.bin) holds only two compiler bodies, 2,959 bytes.
The last two disjoint target extents share the same 1,497 bytes at
source offset 1,462 and identical destinations, LSDA and decoded CFI.
Their linked code differs at 45 bytes in operand fields. They represent
one implementation shape. [records.json](records.json) gives all
21 four-byte operands per extent (14 PLT32, six GOTPCREL and one PC32,
addend -4). The destinations are measured in the linked target.
[offline.log](offline.log) reports 4,615 rejected mutations, one per
code or LSDA byte plus a truncation per extent.

Six direct helpers for the bundle and eight for the quorum match
outside their own fields. Others differ in extent, including the
two value serializers in each probe. No helper, caller, independent
link, physical unwind, vtable, data or identity credit. Next check
whether the 32-byte key adapter can reproduce the 369-byte writers.

## Reproduce

Static only. Linux AMD64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7
and GNU readelf 2.42. Build adapted from the uint-pair-element probe,
checker from log-data-entry. Capture uses --record and registration uses
--register then make catalogue. Replay ignores compiler disambiguators
in symbol names.

```sh
set -e
p=research/work-items/RE-001-node115-row-pair-elements
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/rows-a work/rows-b; do
    python3 -B "$p/check.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
