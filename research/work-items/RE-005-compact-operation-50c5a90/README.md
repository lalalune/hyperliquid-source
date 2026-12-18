# RE-005 #3912 · OutcomeDeployOperation compact JSON at 0x50c5a90

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree c5ea6f6edc. Static comparison of one complete .text FDE.
All addresses are ELF virtual addresses. No captured or rebuilt executable ran.

## Evidence

The [owned inventory](../RE-010-node115-action-wire-owned-inventory/)
identified the operation by the 13 names. The compact path has an inbound
jump at 0x506f58a and a call at 0x512a75b. Its FDE is
[0x50c5a90, 0x50c7b0b). At entry the first word of the record in rdi
determines the arm. The xor at 0x50c5ab0 clears the sign bit of a negative
word. The cmovs at 0x50c5abb uses that result only for negatives.
Nonnegative words select arm 8. The jump at 0x50c5ad0 uses signed
32-bit displacements relative to 0x91a1c8. The object table and #115
give these same offsets. The interpretation assumes valid Rust values.
There is no bounds check here for arbitrary invalid negative words.

| Index | Offset | Tag | Selected evidence |
| ---: | ---: | --- | --- |
| 0 | 0x42 | registerTokensAndStandaloneOutcome | 0x50ca320 |
| 1 | 0x963 | registerTokensAndQuestion | quoteToken at +128, pairs at +8 and +56, namedOutcomes at +104 |
| 2 | 0x5a7 | settleOutcome | 0x50bfdd0 |
| 3 | 0x643 | settleQuestion2 | question at +56, outcomeSettlements at +64 to 0x5006df0, pair at +8 |
| 4 | 0x2ee | changeOutcomeDescription | outcome at +32, description via 0x5131210 |
| 5 | 0xb0f | registerAndAssociateNamedOutcome | question at +112, args via 0x50ca320 |
| 6 | 0xd1f | changeQuestionDescription | question at +32, description via 0x5131210 |
| 7 | 0x89e | registerTemplate | 0x50c2320 |
| 8 | 0x107f | registerTemplateGroup | 0x50c2320 with the record base, +152 to 0x5008730 |
| 9 | 0x50b | registerStandaloneOutcomeFromTemplate | 0x50c9430 |
| 10 | 0xea0 | registerQuestionFromTemplate | 0x50c9430 then 0x502fb60 |
| 11 | 0xde | registerAndAssociateNamedOutcomeFromTemplate | question at +64 then 0x50cb970 |
| 12 | 0x46f | setSubDeployers | 0x5039b70 |

The five inline integer fields call 0x4dfe400 and conditionally copy
the resulting decimal text. The five named variants call 0x5131820.
On arm 1 a nonzero result from the field calls takes the return path
at 0x50c63e2. The compound check at 0x50c6502 sends a nonzero tag
to 0x50c6cee, which passes code 10 to the syntax error helper.
The successful path appends the two final braces through 0x5b2c010.
These are observations about the serializer, not input validation rules.

## Rebuild and controls

[build.sh](build.sh) makes isolated copies of the RE-010 rmp0814 harness,
the repository's MIT action serializer, serde_core 1.0.229 and serde_json
1.0.154. [fields.rs](fields.rs) and [vec.rs](vec.rs) adapt the latter's
compound and writer methods under its MIT license. The copied vendor
trees retain their notices. This probe specializes only compact output
to a borrowed Vec. It reborrows the writer before reading integer fields,
uses slice extension on the final namedOutcomes key and outlines the
infallible two-brace finish. The alternate writer implementations only
satisfy the library bounds. Their numeric path is unreachable in this
probe. [ids.rs](ids.rs) models distinct Question and Outcome newtypes.
These names, the specialization choices and the compilation partition
are inferences. This is not a general replacement for serde_json.

The earlier 7-unit probe with shared Index wrappers gave 8,171 bytes.
Taking the ordinary u64 field writer's address in the action module
preserves the pointer argument. Omitting that root gives an equal-length
negative control. At 0x50c6496 the target uses lea 0x80(%rbx),%rcx.
The control uses mov, changing the fixed opcode at 0x50c6497.

Two clean ThinLTO builds agree on the 8,315-byte STT_FUNC, relocation
records, helper objects and unwind. The linked CIE and CFI agree with
the target and neither has an LSDA. [bodies.bin](bodies.bin) is the
unplaced compiler object body. 7,599 bytes match raw. All 7,463 fixed
bytes agree outside 213 four-byte fields with addend -4. There are
37 PC32 fields including the switch, 170 PLT32 and six GOTPCREL
fields. One qualified function, zero raw-equal functions.

[census.json](census.json) retains the operand record, table, helper
bytes and resolved destinations. The resolver blanks the entire writer
with both 00 and ff before placement. Candidate addresses were selected
during static analysis. It checks each literal against a finite pool,
including the 29-byte plural at 0x91b48f and 28-byte singular at
0x91b4ac. The next string starts with s at 0x91b4c8. It checks all
13 table entries, the memcpy import at 0x64df508 and the relative
relocation from 0x64e0b08 to 0x5c54800. All placed bytes agree.
Moving any single destination by one, dropping any single field,
corrupting the endpoints and changing the length by one fail.

## Limits

[offline.log](offline.log) records all 20 helper comparisons. Twelve
agree outside their own fields, including two paths to 0x5b2c010.
Eight differ in length. Sequence and field destinations use reviewed
symbol and size associations. They do not prove generic type identity.
Other packets independently qualify [Template](../RE-005-compact-template-50c2320/),
[TemplateInstance](../RE-005-template-instance-50cb970/),
[PricedTemplateInstance](../RE-005-priced-instance-50c9430/) and
[settlement](../RE-005-compact-settlement-50bfdd0/).
Nested relocations, diagnostic data, helper unwind and complete ELF
identity remain open. No vtable operand was identified in the writer.
No helper or twin credit and no gate change. Next compare the pretty
writer at 0x50c35b0 with the same numeric types.

## Reproduce

Run at the repository root on Linux x86-64 with rustc 1.95.0, GNU
binutils 2.42, Python 3.12 and the locked offline dependencies.
The build uses 13 dependency codegen units and seven for the probe.

```sh
d=research/work-items/RE-005-compact-operation-50c5a90
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d --no-show-raw-insn --start-address=0x50c5a90 --stop-address=0x50c7b0b artifacts/node/115/hl-node
bash "$d/build.sh" work/aw22a
bash "$d/build.sh" work/aw22b
bash "$d/build.sh" work/aw22control control
python3 -B "$d/census.py" --builds work/aw22a work/aw22b work/aw22control
python3 -B "$d/census.py"
python3 -B tools/byte_window_overlaps.py
```
