# RE-005 #3912 · TrailingStopOrderAction at 0x51a1580

Action-wire, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only static comparison. All addresses are original ELF VAs.

## Result

[MessagePack dispatcher](../RE-005-i3912-action-rmp-fields/operands.tsv)
0x4d84400, arm 89, calls 0x51a1580 from 0x4d86d68. One complete .text
FDE [0x51a1580,0x51a1966) matches the independent Rust serializer.
No helper or twin is counted. The [object](unlinked.bin) matches 908/998
raw and 890/890 outside the 27 compiler fields. The [linked body](bodies.bin)
matches 998/998 under the placement assumptions below.
All 22 decoded CFI rows agree. Neither FDE has an LSDA. See the
[raw differences and fields](comparison.json) and [replay output](offline.log).

## Method and limits

Use the [same candidate](../RE-005-i3912-trailing-stop-owned/candidate.patch)
as the 1104-byte sibling, inline with distinct Text and DecimalString
payloads. Original type names are unknown. The sibling's locked rmp 0.8.14
harness gives 990 bytes here. It computes a boolean marker before testing
capacity where #115 first tests capacity. Switching to the existing
RE-010-alt-action-serializers harness with vendored rmp 0.8.15 gives
998 bytes, including the stack slots and ordering. The harnesses differ
in more than one input. This result does not identify a dependency version.

Redact the writer with zeros, remove it from the FDE search and predict
all fields. Repeat with FF and require the same placements. No target
operand bytes enter the object. Prior inspection informed witness choice.

* Nine PC32 references use the unique exact literal among RIP-relative
  LEAs in 0x51a2f70, 0x51a1970 and 0x5196bc0. RetracementWire occurs twice.
* For the 18 PLT32 fields, use the compiler symbol. For rmp::encode,
  intersect the published rmp dependency registrations with direct calls
  from 0x51a2f70 and verify the destination extent and SHA-256. This
  establishes destinations under the existing assignments. In this build
  write_map_len and write_array_len at 0x57ce100 and 0x57ceba0 differ
  despite matching lengths (735 each). write_str at 0x57cf860 has 1307
  vs 1201 bytes and write_uint at 0x57d00b0 has 785 vs 405.
* For the other six destinations require matching Rust bodies outside
  compiler relocations and check literal and table operands in all
  same-size FDEs starting at or above 0x4d00000. The separate caller
  0x51a2f70 selects finish_grow and reserve among 11 and 10 matches.
  Marker, serialize_bool and serialize_field are unique in this search.
* The remaining newtype-variant pair 0x53001a0 and 0x5301c00 has identical
  fixed bytes and outgoing destinations. There is no unique prediction
  from callee content. Test the lower address as a hypothesis. Both
  original calls match it. The higher address fails at offsets 578 and
  824. No claim about a general linker ordering follows.
* Write S - P - 4 into each four-byte zero field. Compare the full FDE.
  A flipped opcode, short candidate and all 27 individual shifts by eight
  fail. Whole-ELF identity, transitive helper, data, vtable and unwind
  encoding comparisons and the component denominator remain open.

## Reproduction

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
GNU patch, binutils 2.42 and rustc/Cargo 1.95.0. The sibling build
function copies the real locked harness and crate into work/stop7-model
(leave that path free) and applies the sibling patch. Release ThinLTO,
16 codegen units, overflow checks, save-temps, offline, five jobs,
x86_64-unknown-linux-gnu. Two fresh directories agreed. No binary runs.

```sh
D=research/work-items/RE-005-i3912-trailing-stop-borrowed
python3 "$D/borrowed.py" work/borrowed-a --build
python3 "$D/borrowed.py" work/borrowed-b --build
python3 "$D/borrowed.py" work/borrowed-b | diff -u "$D/offline.log" -
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Existing registration

At 34876bfa58 the copy scan already covers this FDE as
`node115-dcopy-51a1580`. Its source at offset 950 in
[RE-005-i3912-tagged-order-arms](../RE-005-i3912-tagged-order-arms/bodies.bin)
agrees with all 998 [compiler bytes](unlinked.bin) and the
27 relocation fields agree. One relocation-qualified comparison,
zero raw matches and no additional window. [Address predictions](bodies.bin)
test the differing destinations in this copy and receive no raw credit.
