# RE-001 #3906 · Signed size in the SmallMap visitor at 0x3753020

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 9c91714319 plus this packet's price probe. ELF VAs, exclusive ends.
No execution of a captured or compiled program. No gate change.

## Observations

The registered foundation visitor [0x3753020, 0x375328c) calls the
u64 key parser at 0x3f4ca70. The value call at 0x3753156 (e8 c5 45 ac 00)
reaches [0x4217720, 0x4217ddf), FDE 0x129796c. The object relocation
at +311 selects the independently compiled signed reader. Both calls
to parse_integer reach 0x3ef2440. At 0x4217971 the test of r14 and
JNS at 0x4217974 accept a clear top bit. A set bit on this unsigned
path reaches the call to 0x41fbb80 at 0x421797f. Its +25 field selects
the SziPriv u64 conversion error at 0x441370. This boundary separates
2^63 − 1 from 2^63. The separate signed arm at 0x4217961 loads the word
and jumps to 0x4217a02. No JSON input was run.

The dispatch at 0x7c7738 has 33 signed entries. All match the compiler
labels, with six distinct destinations. The sequence path calls
has_next_element at 0x3f4cb30 twice, deserialize_i64 at 0x3fbc6a0 and
ignore_value at 0x3ef1b00. Two invalid types and a length failure all
select the Expected table at 0x6483378. Its RELATIVE slot at +24
selects 0x4229970, whose format at 0x43ad38 names i64 and SziPriv.
The caller and reader share read.rs line 570 column 9 via distinct
Locations. The private type is supported by the two strings. Market,
the public wrapper, crate partition and drop users are probe choices.

## Comparison

The [previous size probe](../RE-001-node115-l1-size-readers/) gave
1,686 bytes for this reader. [build-size.sh](build-size.sh) extends
the same locked dependencies as [the price build](README.md), placing
a generic DeserializeSeed in small_map and the RE-004 signed visitor
in pairs. The visitor's module retains the addresses of both drop functions,
invalid_length and custom specialized for fmt::Arguments.
The consumer uses 16 codegen units and drop_by_reference. Rust 1.95.0,
O3 ThinLTO, overflow checks, v0 symbols, disabled linker. Two fresh
builds reproduce the complete object body [size.bin](size.bin), fields
and hashes [size.json](size.json) and [size.log](size.log).

| FDE | Raw equal | Equal outside fields | Four-byte fields |
| --- | ---: | ---: | ---: |
| 0x3753020 | 571/620 | 564/564 | 14 |
| 0x4217720 | 1,563/1,727 | 1,555/1,555 | 43 |

Only the reader is proposed for fp-assets, following the size inventory.
The caller stays in foundation. Masks use actual PC32, PLT32 or GOTPCREL
object fields with addend −4. The 26 distinct matching FDEs including
both rows total 7,095/7,742 raw and 7,058/7,058 outside 171 fields.
One raw-identical body at 0x452a050 (16 bytes). Their normalized unwind records agree under
tools/unwind_compare_115.py, including CFA programs and exception tables.
The log records the caller's four and the reader's twelve LSDA sites.
The five data records agree over 128 bytes and five RELATIVE bindings.
No additional helper or data registration.

[extra-io.log](extra-io.log) retains the control with the two price
types' additional I/O drop users. The same map still qualifies, but
the reader is 1,724 bytes. At +0x59a it loads the field value from
[r15+8]. The target passes the field address to 0x4232440. The two
unsigned 1,729-byte readers fail as alternatives. Truncation, a changed
opcode, shifted switch base, changed data addend and removed data
relocation fail. Flipping each of the 43 masked displacements passes
the code mask but changes the decoded address. Placement is observed,
not predicted.

The first probe put invalid_length behind a non-inlined wrapper. It
matched the reader but gave a 75-byte helper with a specialized custom
call. Retaining the address of custom allows a direct invalid_length
call and preserves the format argument. All 82 bytes at 0x45a8f80
agree outside four fields (67 raw). The extra PC32 field at +63
selects the invalid length format at 0x44a7ff. The two Display bodies
at 0x1689420 and 0x452a050 and the custom body at 0x46f32c0 qualify
in this build as well.

The first I/O error drop was 163 bytes with zero deallocation flags.
In [0x4232440, 0x4232511) the target tests the dynamic layout twice.
At 0x423248d and 0x42324d7 it reads alignment from vtable +16.
Both paths pass zero for alignment at most 16 and at most the size,
and the count of trailing zero bits otherwise. Modeling this in the
probe's dealloc gives 189/209 raw and 189/189 outside five fields.
The normal and unwind paths each have two sdallocx transfers via
0x64df4a0. The dynamic destructor at 0x4232481 remains unbound.
This matches the [earlier drop](../RE-001-i3925-vaults-error-drop/)
in the reader build. The probe's allocation stub is not a general
allocator and the probe is never linked for execution.

Four callee extents still differ in this build. Separate registered
builds recompare successfully for the key parser, peek_error, error
and parse_str. The allocator, deeper bindings, final layout and
integrated identity remain open. Next isolate why parse_str via
0x64e08f8 takes 1,069 bytes here versus 619 at 0x5c56b60.

## Replay

Use the repository root on Linux x86-64 with the Python dependencies
from the price recipe. Use fresh paths. The price directories below
come from that recipe. Initial capture uses --record in place of
--compare for the signed reader. Use --register for upsert_windows
and --check after registration.

~~~bash
set -eu
p=research/work-items/RE-001-node115-foundation-map-price
for i in A B; do
    bash "$p/build-size.sh" "work/mapPrice$i" "work/mapSize$i"
    python3 -B "$p/check.py" "work/mapSize$i" --compare size >"work/mapSize$i.log"
    cmp "$p/size.log" "work/mapSize$i.log"
done
bash "$p/build-size.sh" work/mapPriceA work/mapSizeCtrl extra-io
python3 -B "$p/check.py" work/mapSizeCtrl --compare extra-io >work/mapSizeCtrl.log
cmp "$p/extra-io.log" work/mapSizeCtrl.log
python3 -B -m pytest -q tests/test_assets_priv_qty_visitors_115.py tests/test_foundation_small_map_json_wave2_115.py
~~~
