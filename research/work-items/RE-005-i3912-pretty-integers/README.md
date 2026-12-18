# RE-005 #3912 · Pretty JSON integer Action arms

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base acc886c22f. Static only. Can the two tagged payloads be
reproduced including the order of field loads, formatting and indentation?

Both payloads are already registered by RE-010-alt-action-serializers
(442b0aef64 on main). This independent build retains the caller, helper,
decimal bounds and unwind comparisons. It contributes zero new windows.

## Observations

The .text FDE at 0x36aef70 advances the payload pointer by eight and
passes Action, variant, type and the lower-camel-case tag. census.json
records each 100-byte dispatch block, its literals and the callee FDE.
All addresses are ELF VAs. Ends are exclusive.

| Variant | Call | Full FDE | Equal raw bytes | Equal outside relocations |
| --- | --- | --- | ---: | ---: |
| CDeposit2 | 0x36af138 | 0x46ab040..0x46ab2e6 | 609/678 | 606/606 |
| TwapCancel | 0x36af75f | 0x46ac260..0x46ac5ef | 820/911 | 815/815 |

CDepositAction2 loads the first eight bytes before writing key wei.
TwapCancelAction first loads four bytes at +8 for a and then eight at
+0 for t. Both call 0x471ba50 for the tagged struct and 0x4713ba0 per key.
The two shorter writes of colon and space precede the TwapCancel conversions
at +192 and +347. All three conversions return a pointer and length used
in the capacity check and memcpy. The two bodies have five and seven
reserve sites respectively. The zero indentation width path stores the
updated length at +423 or +583. Both bodies use the memcpy GLOB_DAT slot
0x64df508 directly for numbers and through rbp for indentation. No
vtable call identified in either body.

## Implementation and comparison

driver.rs models the loads as u32 and u64 copies passed to SerializeStruct.
The formatting helpers index decimal pairs and check bounds of 10 and
20 respectively. Signedness and field types are inferences. The other
variants provide compilation context only. No EVM payload claim.
build.sh uses the locked RE-010 rmp0814 harness dependencies, rustc 1.95.0,
optimization level 3, overflow checks, ThinLTO and two codegen units.
profile.py specializes a scratch copy of serde_json 1.0.154 as in the
pretty-labels experiment, passing the inner writer to both integer methods,
inlining the write wrappers and outlining itoa conversion per writer type.
These are build hypotheses. No captured bytes enter the build.

Two fresh builds agree on the complete object excerpts in bodies.bin
and census records. Two relocation-qualified arms, zero raw-equal arms.
Only 42 four-byte PC32, PLT32 and GOTPCREL fields with addend -4 are
masked. The object and linked bytes both agree outside those fields.
The arm CIEs and FDE programs agree excluding CIE distance and initial
PC. Neither has an LSDA. Census tests truncate the body and flip a bit
at every byte. Inside a relocation the resolved VA must change. Outside
one the comparison must fail. Keeping tri! instead of ? for indentation
produces a 678-byte CDeposit2 that differs at byte zero and a 909-byte
TwapCancel that differs at +14. Length alone would admit the former.

## Helper limits

No helper registration. The integer conversions at 0x46ef430 and
0x46ef580 have equal CFI and the same 200 decimal-pair bytes. Each has
two unmasked differences. Node compares with 10 or 20 and uses unsigned
ja. The build compares with 11 or 21 and uses jae. The bounds are
equivalent. census.json retains both encodings. The 784-byte struct
helper agrees outside relocations with four additional DW_CFA_nop bytes
in the rebuilt FDE. The key helper is 522 bytes against 520. The reserve
and both panic helpers agree outside relocations with equal CFI. Syntax
at 0x5c54800 agrees outside relocations with exception metadata open.
The inserted map entry shifts the panic lines in ser.rs from 664 and
2032 to 672 and 2040. Path lengths also differ. Data placement, nested
calls, external implementations, behavior and ELF identity remain open.
No gate change. Next isolate the extra two bytes of serialize_key.

## Reproduce

Run from the repository root with fresh output paths. offline.log records
the two builds performed from work/new15 and the comparison. Neither
the captured nor the compiled executable runs.

```sh
d=research/work-items/RE-005-i3912-pretty-integers
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" work/ints15a
bash "$d/build.sh" work/ints15b
python3 -B "$d/census.py" --builds work/ints15a work/ints15b
python3 -B "$d/census.py"
python3 tools/byte_window_overlaps.py
```
