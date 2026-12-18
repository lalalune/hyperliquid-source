# RE-005 #3912 · MessagePack trailingStop at 0x51a1970

Action-wire, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Rust source and harness at 0f07a4eb9d with [disposable patch](candidate.patch).
Only static ELF comparison. Addresses are ELF virtual addresses.

## Evidence

Tag 89 in [the dispatcher records](../RE-005-i3912-action-rmp-fields/operands.tsv)
calls this serializer at 0x4d896e8. Its complete .text FDE spans
[0x51a1970,0x51a1dc0). The sibling call at 0x4d86d68 reaches 0x51a1580.

The comparison covers **one distinct writer, 1104/1104 bytes equal
after predicted placement**. The unlinked
object has 1023 equal bytes, 1004/1004 fixed. All 25 four-byte compiler
fields have addend -4. The 22 decoded CFI rows match and neither side
has an LSDA. See [offline output](offline.log), [unlinked bytes](unlinked.bin),
[linked bytes](bodies.bin) and [all differences and candidates](comparison.json).

## Rust comparison

The target has separate calls at 0x51a1bdc and 0x51a1c2f to the same
184-byte helper at 0x5301220. With both variants holding Text, the
inline Rust implementation shares one call and produces 1099 bytes.
Using Text for pct and DecimalString for px retains both calls. These
existing string wrappers are a hypothesis about distinct types, not a
recovery of their original names. The compiler emits different helper
symbols whose bodies both match that one destination outside relocations.
The experiment leaves the shared source and Cargo graph intact.

The measured writer is overwritten with zeros and removed from the search.
Repeat with FF and require identical results. Predict the six PC32 references
using literal bytes and decoded RIP LEAs in the sibling writer. For each
of 19 PLT32 calls search all FDEs starting at or above 0x4d00000 for the
same symbol size, fixed bytes and any literal and table contents.
All matches except reserve are unique there. Intersect the ten reserve
candidates with the sibling's references to obtain 0x5963a10. Write
S - P - 4 to the zero object fields before comparing the entire body.

| Direct callee | VA | Size |
| --- | --- | ---: |
| write_str | 0x57cf5d0 | 650 |
| write_uint | 0x57cfd20 | 901 |
| Marker::to_u8 | 0x57d0b20 | 78 |
| serialize_bool | 0x52f0010 | 112 |
| serialize_newtype_variant | 0x5301220 | 184 |
| serialize_field | 0x520b0f0 | 332 |
| reserve | 0x5963a10 | 142 |

## Reproduce

Run at the root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7, patch,
GNU binutils 2.42 and Cargo/rustc 1.95.0. Leave work/stop7-model free.
The [script](compare.py) uses the locked RE-010 rmp 0.8.14 harness shared
binary, --offline --release --target x86_64-unknown-linux-gnu, ThinLTO,
overflow checks, opt-level 3, 16 codegen units and save-temps. It never
runs the binary. Codegen partitioning can depend on checkout path.
Two clean output trees agreed. Controls reject a flipped opcode, a
shortened candidate and all 25 individual destination shifts of eight.

```sh
P=research/work-items/RE-005-i3912-trailing-stop-owned
python3 "$P/compare.py" work/stop-a --build
python3 "$P/compare.py" work/stop-b --build
python3 "$P/compare.py" work/stop-single --build --single
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Limits

No helper registrations or gate change. Nested relocations, global data,
vtables, full unwind encoding and the component denominator remain open.
The sibling at 0x51a1580 needs a separate build. The 990-byte candidate
falls short of 998 bytes. Next compare the borrowed writer's write_str
and newtype-variant inlining with the target call sites.

## Existing registration

At 34876bfa58 the copy scan already covers this FDE as
`node115-dcopy-51a1970`. Its source at offset 0 in
[RE-005-i3912-owned-trailing-stop](../RE-005-i3912-owned-trailing-stop/bodies.bin)
agrees with all 1104 [compiler bytes](unlinked.bin) and the
25 relocation fields agree. One relocation-qualified comparison,
zero raw matches and no additional window. [Address predictions](bodies.bin)
test the differing destinations in this copy and receive no raw credit.
