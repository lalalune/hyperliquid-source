# RE-005 #3912 · OutcomeDeployOperation tuple fields in byte sequences

Component action-wire, Linux x86-64 node #115. Static ELF virtual
addresses in artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference ab552c5524 with the [question reader packet](../RE-005-action-question-1873b30/).
No captured binary or Rust harness execution.

## Which missing reader ends the sequence?

The fourth field at 0x183f9a0 is given one unsigned byte. The branch at
0x183fb11 widens it. At 0x183fb34 the expectation table is loaded and
0x183fb7e calls 0x18be120. There is no read of field five on this path.
The two token registration readers encounter the same tuple in field two.
This explains the earlier 1,400, 738 and 1,129 byte overestimates.

[pair.rs](pair.rs) implements the two-string tuple visitor with an
inline unsigned-byte error. It still accepts the two strings through
SeqAccess. The visitor models only the paths studied here. Replacing
the settlement fraction wrapper alone left the 1,400-byte function
unchanged at 24 and 7 units. With just the outer deserialize inlined,
the call at +431 changed to visit_u8 but all three sizes still differed.
Removing just the four-line visit_u8 override from the final build
restores those three sizes, a 607-byte question reader and a
1,354-byte RegisterTemplateArgs. The
24-unit build here inlines that method too. It also changes the
decimal and template ID wrappers in the comparison harness. This
recipe does not establish the original annotations or source code.

| Target range | Rust visitor | Raw equal | Fixed equal | After selected placements |
| --- | --- | ---: | ---: | ---: |
| 0x183f9a0–0x183fcef | SettleOutcomeArgs | 731/847 | 727/727 | 744 |
| 0x184dd60–0x184deb5 | RegisterTokensAndOutcomeArgs | 291/341 | 289/289 | 298 |
| 0x184e680–0x184e7d5 | RegisterTokensAndQuestionArgs | 291/341 | 289/289 | 298 |
| 0x18421e0–0x1842550 | RegisterTemplateArgs | 772/880 | 768/768 | 779 |
| 0x18400c0–0x1840302 | SettleQuestionArgs, existing control | 491/578 | 486/486 | 494 |

The first four distinct target FDEs use three unique compiler byte
sequences, 2,068 unique bytes. The two short functions have different
Rust symbols and require different descriptors at +41 and +176. Their
common bytes occupy one slice of bodies.bin. Swapping the descriptors
fails. The existing [578-byte result](../RE-005-i3912-decoders-unit-layouts/)
reproduces with the split question and outcome types. It gets no new credit.

## Calls and tables

All five visitors reference one compiler vtable symbol. Its sole pointer
at +24 names an Expected formatter. Follow that symbol to a 25-byte
definition with one PC32 field at +14 and resolve its 49-byte literal
through the defining object. In the target the already matched question
reader at +313 selects 0x642c6d8, slot +24 selects 0x22f5a80 and its
literal is "tuple struct UnvalidatedOutcomeNameAndDescription". Check
the full table, formatter outside that relocation and literal. Predict
+407 for settlement and +235 for both token registrations and +509
for RegisterTemplateArgs from this control.

The six compiler reader symbols are distinguished before discarding
crate hashes. Each group uses a shared global symbol and other complete
target visitors to predict its destination. The byte-level evidence
supports a shared wrapper instantiation. The inner decimal type remains
an inference from field use.

- 0x1873e10 +80 and 0x1873cb0 +80 separate Outcome at 0x25d5480
  from Question at 0x25d5180. Both +211 calls select 0x24a3c40 for
  details at settlement +295. 0x1871340 +82 selects 0x25d53e0 for
  both quote tokens.
- SetOutcomeFeeScale at 0x186f8b0 +74, 0x186f640 +218/+297 and
  0x1870f80 +208/+287 share 0x25d5710. The new build gives the
  same symbol to settlement +223, RawRateCurve 0x18279b0
  +117/+209/+297/+386, 0x183d9b0 +283 and 0x184cda0 +381. Their
  former UnvalidatedString roles were inconsistent with these calls.
- The template ID at 0x18421e0 +118 shares 0x25d52a0 with the
  QuestionOutcome parent at 0x1874200 +84, named instance at
  0x1864d10 +112 and instance at 0x184cda0 +115. Table 0x6432430
  points to the Unvalidated formatter at 0x25eb470. Using a separate
  Unvalidated<TemplateId> groups these four calls in Rust too.
  TemplateId(String) is a layout hypothesis. This rejecting byte path
  cannot determine how valid template IDs are interpreted.

## Limits and controls

[comparison.json](comparison.json) registers only original object
bytes. Of 2,409 new target bytes, 2,085 agree raw and all 2,073
outside the 84 four-byte ELF relocations agree. Zero raw-equal functions,
four relocation-qualified. RE-010 checks 15 literal operands in those
four. Diagnostic placements additionally test ten fields by signed
PC-relative displacement. Flipping byte zero or any placed field fails
the remaining comparison. The four retain 74 masks including overflow
locations, formatting, allocator and unwind calls. No placed code is
registered. [objects.json](objects.json) also preserves peer inputs and
original frame records. CIE and FDE bytes match after placing CIE
distance, PC, LSDA and personality references where present. Both
settlement LSDAs and the template LSDA agree verbatim. Neither
token registration has one.

No claim for whole-object identity, other readers, successful payload
decoding, downstream helpers, complete data layout or any progress gate.
Next test the margin table reader at 0x183d9b0 +366 against the
independent caller at 0x1816470 +169.

## Reproduce

From the repository root on Linux x86-64 use rustc 1.95.0, locked
offline RE-010 direct harness, overflow checks, ThinLTO, opt-level 3,
24 units and save-temps. The script edits only a fresh harness copy.
[offline.log](offline.log) records two independent builds. Unit hashes
and mangling can vary. The archived section bytes, masks, symbol groups,
unwind data and comparisons must reproduce. Anonymous LLVM data symbol
suffixes are omitted. The table and its two referents are resolved before
archiving.

~~~sh
p=research/work-items/RE-005-action-outcome-183f9a0
for d in work/settlement-one work/settlement-two; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/outcome.py" --objects "$d/target"
done
mkdir work/pair-control
cp "$p/build.sh" work/pair-control/
sed '/^            #\[inline(always)\]/,+3d' "$p/pair.rs" > work/pair-control/pair.rs
bash work/pair-control/build.sh work/settlement-control
python3 -B "$p/outcome.py" --control work/settlement-control/target
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py tests/test_i3912_decoder_layouts.py
make verify catalogue-check
~~~

For registration only, use the existing decoder unit layout registrar
via `python3 -B "$p/outcome.py" --register`, followed by `make catalogue`.
