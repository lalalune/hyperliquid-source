# RE-001 #3929 · Borrowed pairs at 0x5310290 and 0x531b8b0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 25c55fd3c2. Static analysis only. Two previously unassigned
S3 residuals at original ELF .text virtual addresses.

| FDE | Interval | Bytes | Raw equal | Fixed equal |
| --- | --- | ---: | ---: | ---: |
| 0x134230c | [0x5310290, 0x5310457) | 455 | 424 | 419/419 |
| 0x1344224 | [0x531b8b0, 0x531bb0b) | 603 | 566 | 559/559 |

Dependency vendored-crates, component foundation. No gate change.

## Address and timestamp observations

The iterator step at 0x52a865b calls 0x513f950. In that same caller
0x52a7fc0 the three calls at 0x52a8680, 0x52a86ad and 0x52a883d all enter
this body. The serializer byte at +0x1c selects a buffered path at value
2. The header is either written by 0x57cee80 with length two or emitted
as 0x92 at 0x5310315. The first element uses a zeroed 42-byte buffer,
a 20-byte input and a false leading-zero flag. GOT 0x64e4d08 resolves
to the registered impl-serde to_hex_raw body 0x2eabb50. The next call
is write_str at 0x57cf5d0. The second element starts at +20 and goes
through 0x5321780, which calls 0x5307170 at 0x5321866. That formatter
writes a T separator (0x54 at 0x53071e1). Tuple end is 0x5325140.
The checker decodes from FDE starts and checks these edges and operands.

### Interpretation and controls

The matched symbol belongs to serde_core's Serialize implementation for
&T. [pair.rs](pair.rs) instantiates it with a borrowed (Address, Time)
pair. The address-sized hex field and time formatter are consistent with
these choices. They do not establish the application's names, the parent
container, or all timestamp semantics. The reference roots include both
slice and collection serializers to expose the shared instance. A direct
owned tuple root with the timestamp element forced out of line produced
461 bytes at two codegen units, including two reserve paths. The borrowed
probe matches at 4, 8 and 16 units. The retained records use 16.

## Comparison

Two builds produced identical [objects.bin](objects.bin) and
[records.json](records.json). For 0x5310290 all 419
outside the six PLT32 and three GOTPCREL fields equal. All fields have
width four and addend -4. The checker binds each symbol role and native
destination, including both free calls through 0x64df4a0 to 0x635de30,
and checks the PLT slot for _Unwind_Resume. All 12 decoded CFI rows
and 16 LSDA bytes at 0x3a2a6c agree. Each code and LSDA byte was
individually flipped, and a truncated target was rejected (472 controls for this body).

For 0x531b8b0 all 559 bytes outside seven PLT32, three GOTPCREL and one
PC32 field agree. The PC32 field references the same seven SideMap bytes
in both objects. There are 24 matching decoded CFI rows and 28 matching
LSDA bytes at 0x3a32dc. The same corruption sweep rejects 632 cases.
All fields use the same width and addend as above.

## SideMap observations and interpretation

0x52aa060 calls 0x531b8b0 at 0x52aa2be. Two more calls at 0x52c876b
and 0x52c8805 come from 0x52c85f0. The key path calls 0x5323e50,
which loads a full word through the supplied pointer and passes it
to write_uint. The second path names SideMap at 0x91b3d1 and calls
0x52f4cc0. This newtype writer invokes 0x548e970 twice, 16 bytes
apart. That helper writes keys b and s and calls write_uint for both.
These are the unbuffered counterparts of the [p19 map observations](../RE-002-node115-p19-l1map-rmp-encoders/).

[side.rs](side.rs) uses the PositionMap probe's iterator and models
SideMap as two records with optional zero-suppressed b/s fields. The
compiler produces serde_core Serialize for (T0,T1) over references.
The wrapper name is direct evidence. The key's application type and
the meaning of the two amounts are inferred. Adding other borrowed
u64 key instantiations keeps the first element out of line. At 16
codegen units the body is 591 bytes. At four it matches all 603.

## Limits

[offline.log](offline.log) records helper extents. The two probes
differ from the target for write_array_len. The first also differs for
write_str and the timestamp element, the second for the newtype writer.
Equal-size direct helpers agree outside their own operand fields.
None of their transitive relocations are claimed. The hex writer in the
harness models the interface independently. Its body, allocator,
unwinder, final placement, physical CFI encoding and whole ELF remain
outside this comparison. No vtable dispatch occurs in the selected bodies.
No helper credit. In particular 0x5321780 already has a trading-state
encoders registration. Next investigate the 0x52a7fc0 parent.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and GNU readelf 2.42. [build.sh](build.sh) uses the
locked RE-006 TWAP harness offline, unmodified rmp 0.8.14 and rmp-serde
1.3.0, opt-level 3, checked overflow and ThinLTO. The checker adapts the
PositionMap packet. Initial capture used --record then --register and
make catalogue. The comparison ignores compiler hash suffixes in symbol
names only. Neither the captured node nor the probe is run.

```sh
set -e
p=research/work-items/RE-001-node115-borrowed-pair-rmp
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/pair-a work/pair-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Registration

Only 0x5310290 is registered from this packet. Main registers 0x531b8b0 from the
[p19 encoder packet](../RE-002-node115-p19-l1map-rmp-encoders/). The comparison of that
body here stays a replay, and check.py verifies that the p19 window owns the extent.
