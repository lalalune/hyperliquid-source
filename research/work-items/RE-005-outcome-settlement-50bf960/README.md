# RE-005 #3912 · OutcomeSettlement pretty JSON at 0x50bf960

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 59a8e3d7f48adb4f1db01eb25ff17c6a32c09eb5. ELF VAs throughout.
Static only. No probe, node or visor executed.

## Evidence

At 0x5037bc1 the [RE-010](../RE-010-alt-action-serializers/)
sequence collector at 0x50379a0 calls 0x50bf960. Its fifth
relocation names OutcomeSettlement::serialize. The complete target
FDE [0x50bf960,0x50bfdc6) writes the keys outcome, settleFraction,
details and nameAndDescription via 0x510d230. Its fifth field is
the [sideNames writer](../RE-005-side-names-5115180/) at 0x5115180.
The last two input offsets are 0x30 and 0x60. The result of each
pair writer is tested before the next call. At 0x50bfc0d the success
path calls 0x5115a20.

[settlement.rs](settlement.rs) tests the field order of the existing
[OutcomeSettlement](../../../src/node115-alt-trading-action-serialize/src/outcome.rs)
with Index, two Text values, a Text pair and a separately serialized pair.
This identifies a specialization. It leaves the original type names,
full enum dispatch, error propagation in other writers and original
compilation settings open.

## Implementation and comparison

Two clean builds of the RE-010 locked indented binary agree on the
object, fields, children and unwind program. The probe keeps the key,
sideNames and struct end out of line. The default entry and tuple and
sequence end use forced inlining in private copies of serde_core
1.0.229 and serde_json 1.0.154. The other field and value methods
retain ordinary inline hints. No changes to imported code in the tree.

[census.py](census.py) fills the body with 00 then ff before placement.
Neighboring writers 0x50bfdd0 and 0x50c0580 agree on all four literal
addresses. The former also supplies the decimal helper. The 0x50c1800
writer supplies the escape, sideNames, pair, end, reserve and add-overflow
operands. The scalar entry 0x506b0f0 supplies the key, memcpy, unreachable
message, panic location and slot. The checker validates the dynamic slots,
both serde_json locations and independently linked RE-002 bodies.
PC32, PLT32 and GOTPCREL fields use destination minus field VA minus four.

One first-party FDE, 1,022 of 1,126 object bytes equal, 1,006 of
1,006 equal outside 30 four-byte fields. The 1,126-byte prediction is
diagnostic only and contributes no raw equality. No LSDA,
equal CIE and CFI programs excluding absolute frame placement. No credit
for the caller, siblings or children. [census.json](census.json) includes
unplaced code and relocation records. [bodies.bin](bodies.bin) contains
untouched compiler output. [offline.log](offline.log) records the
endpoint, length and field mutations. Forcing both serialize_value and
serialize_field to inline keeps the size and all relocations, but reverses
a load and an address calculation at offsets 590 through 598. The control
is rejected even outside the relocation fields.

Four same-build children qualify outside their relocations, including
the 1,305-byte sideNames object with identical field layout. The key,
end and reserve helpers differ in extent (522/520, 348/330 and 127/142).
These destinations have independent linked matches. A joint helper build,
other data and vtables, full linker layout and component identity remain
open. No gate change. Next compare the compact sibling at 0x50bfdd0.

## Reproduce

From repository root on Linux x86-64 with rustc and Cargo 1.95.0,
Python 3.12 and GNU binutils 2.42. ThinLTO release build with overflow
checks and 13 dependency codegen units, four for the binary.

```sh
d=research/work-items/RE-005-outcome-settlement-50bf960
bash "$d/build.sh" work/set10a
bash "$d/build.sh" work/set10b
python3 -B "$d/census.py" --builds work/set10a work/set10b
python3 -B "$d/census.py"
bash "$d/control.sh" work/set10control
python3 -B "$d/control.py" work/set10controlbuild
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add `--write --register` to the two-build command to regenerate through
register_census_delta and byte_windows_io in fp-action-wire.json. Then run
make catalogue.
