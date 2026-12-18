# RE-001 #3906 · Which L1Map rows do the stream readers consume?

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against ELF virtual addresses. Reference 4b32c077c7,
with the repository's MIT RE-008-alt-oracle-hip3-template models and
RE-001-node115-foundation-rmp-row-cleanup visitor design. The claim
covers four complete .eh_frame ranges. No additional helper, twin,
dependency or gate credit.

## Evidence

Each range ends just before the stated end VA. The call sites are direct
calls decoded inside caller FDEs. Counts compare post-ThinLTO STT_FUNC
bodies from two separate locked release builds.

| Start | End | Caller | Call site | Access | Raw equal | Equal outside fields | Fields |
|---|---|---|---|---|---:|---:|---:|
| 0x373c250 | 0x373c4db | 0x3c8b300 | 0x3c8b532 | JSON map | 595/651 | 587/587 | 16 |
| 0x3753620 | 0x37539f4 | 0x335f1b0 | 0x335f2e5 | MessagePack map | 910/980 | 908/908 | 18 |
| 0x3767ac0 | 0x3767d33 | 0x3c8b300 | 0x3c8b3f1 | JSON sequence | 575/627 | 571/571 | 14 |
| 0x37727e0 | 0x3772b27 | 0x31e31c0 | 0x31e33a3 | MessagePack sequence | 778/839 | 775/775 | 16 |

Three readers share growth at 0x43bc2f0 (72 bytes per row), conversion
at 0x3cb81c0, and cleanup at 0x3da7270, 0x36d76f0 and 0x36d8f30.
The MessagePack call at 0x3772902 reaches 0x3257a80. Its compiled
TupleVisitor for ReferenceOracleKey and MedianStreamTracker<Px> agrees
outside relocations (2,782/2,924 raw). The JSON map key and value
readers at 0x37bdc20 and 0x3f4c380 also qualify with those models.
The shared destinations support the same row inference for the JSON
sequence. Its element reader is still short by 43 bytes.

The fourth reader references User at 0x45a0ec and grows by 56-byte rows.
At 0x375373e it calls 0x33bf120. Both CValidator to LatestValue<f64>
and CValidator to LatestValue<Px> compile to qualifying 2,073-byte
decoders there. Following the calls at 0x33bf255 and 0x33bf303
distinguishes them. The f64 map and sequence visitors match at
0x3753290 and 0x3767d40 outside 12 and 10 fields respectively. The Px
visitors have different lengths (859 vs 910, 594 vs 600). The map
visitor also loads CValidator at 0x37533b6. This supports a nested
L1Map keyed by User with validator samples as values. Equivalent
newtypes and the original application-level meaning remain unresolved.

## Implementation and comparison

src/main.rs accumulates entries from map or sequence access. The
MessagePack paths cap the hint at 1 MiB divided by row size (18,724
or 14,563 rows). Zero hints branch to 0x3753838 and 0x377283b.
The conversion rejects duplicate keys with the literal at 0x79dce8.
Both JSON paths take their initial flag from DL. The harness retains
deserialize_any and deserialize_struct callers to reproduce this ABI.
The library retains append and collect consumers. These are build
conditions, not evidence for the original caller source.

bodies.bin contains the four compiled bodies. census.json records raw
differences, full body hashes, fields, resolved destinations, symbols,
helper comparisons and LSDA bytes. All four bodies qualify after
excluding only the 64 four-byte PC32, PLT32 and GOTPCREL fields from
their own objects, each with addend -4. Of 3,097 bytes, 2,858 agree
raw and 2,841/2,841 outside those fields. None match entirely raw.
Replay checks literals, GOT bindings, direct targets, _Unwind_Resume,
CFI and LSDA. The CFI comparison excludes the CIE personality pointer,
FDE CIE reference, initial location and LSDA pointer. It checks the
associated records separately, including slot 0x64efa28 to 0x5cad7b0.

The control halves the preallocation limit and removes the second JSON
caller. It changes four unmasked bytes in each MessagePack function and
yields JSON lengths of 662 and 624. A separate exploratory removal of
the retained value drops left all four matches intact. Shifting by one
byte and flipping an opcode fail the byte comparison. Flipping each
field or redirecting the pending row destructor to the vector destructor
passes masking but fails the destination check.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0 (59807616e, LLVM
22.1.2), Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and GNU
c++filt 2.42. Use distinct fresh directories. build.sh sets v0 symbols,
16 codegen units, five jobs, offline locked dependencies, release
ThinLTO and overflow checks. No captured or rebuilt executable runs.

```sh
p=research/work-items/RE-001-node115-foundation-stream-rows
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/stream18-1
bash "$p/build.sh" work/stream18-2
bash "$p/control.sh" work/stream18-negative
python3 -B "$p/replay.py" work/stream18-1 work/stream18-2 --control work/stream18-negative/target >work/check18-stream.log
cmp "$p/offline.log" work/check18-stream.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

## Remaining gaps

offline.log includes unequal helper lengths. In particular the compiled
conversions are 480/478 and 475/469 bytes, the Vec destructors are
934/340 and 918/308, and nested growth is 88/100. Agreement at a call
site leaves those differences open. Transitive relocations, data,
indirect dispatch, vtables and whole-program equivalence remain open.
Next check whether the JSON sequence seed at 0x3f77440 differs in the
tuple element error path.
