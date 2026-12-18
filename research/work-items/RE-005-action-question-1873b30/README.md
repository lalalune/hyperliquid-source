# RE-005 #3912 · Separate question, outcome and quote token readers

Action-wire. Linux x86-64 node #115, static artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses, decimal offsets of displacement fields. Source
base f0ed5512ce with [decoder peers](../RE-005-action-decoder-peers-2416260/)
and [Address](../RE-005-action-address-24257f0/). No executable ran
from the capture or the probe.

## Question and implementation

The [RE-010 harness](../RE-010-alt-action-deserializers/) models the
question, outcome and quote token fields of outcome.rs as Unvalidated
of Token. The two 24-unit direct-reader alternatives each give one
symbol for 11 calls including all five subjects below. The prediction
from token peers fails at 0x1873b30 and 0x1873cb0. Can we predict the
destinations independently of those peers?

[build.sh](build.sh) changes the four question and two outcome fields
in a scratch copy to use the existing user::Question and user::Outcome
newtypes. It leaves quote tokens unchanged. [question.py](question.py)
groups sequence visitors by the full invalid_length symbol, matches
their expected strings and follows the next PLT32 symbol within each
group. Two independent builds each have two alternatives. Each has
three distinct global readers and three local vtables with one shared
Expected::fmt. The type assignments are inferences. Other newtypes
could reproduce this partition and the original integer types remain
unknown.

## Witnesses and comparisons

Use the following independent visitors to assign a destination to
each compiler symbol. Require a pointer and exact length for the
compiled struct description, the Expected vtable at 0x641ce90, the
invalid_length call to 0x17fbb40, then a call with stack result at
rsp+16. [comparison.json](comparison.json) saves the prefixes through
these calls, descriptors, extents and full target hashes. The target
witnesses have different sizes from the 24-unit build. These are only
call-role observations. No partial body is scored.

| Witness | Struct | Field | Compiler / node bytes | Destination |
| --- | --- | ---: | ---: | --- |
| 0x18400c0 | SettleQuestionArgs | +85 | 607 / 578 | 0x25d5180 |
| 0x183f9a0 | SettleOutcomeArgs | +88 | 1400 / 847 | 0x25d5480 |
| 0x184dd60 | RegisterTokensAndOutcomeArgs | +85 | 738 / 341 | 0x25d53e0 |
| 0x184e680 | RegisterTokensAndQuestionArgs | +85 | 1129 / 341 | 0x25d53e0 |

All five complete Rust subjects retain the RE-010 section bytes and
relocation geometry. Their first-field symbols now predict the following
calls. Swapping each destination with either alternative fails all ten
comparisons. Replacing the displacement with the token prediction would
fail the first four. All five byte-zero flips and all five displacement
flips fail with the remaining masks.

| Subject | Variant | Field | Destination |
| --- | --- | ---: | --- |
| 0x1873b30 | RegisterAndAssociateNamedOutcomeFromTemplate | +87 | 0x25d5180 |
| 0x1873cb0 | ChangeQuestionDescription | +80 | 0x25d5180 |
| 0x1873e10 | ChangeOutcomeDescription | +80 | 0x25d5480 |
| 0x1873f70 | RegisterAndAssociateNamedOutcome | +87 | 0x25d5180 |
| 0x1871340 | EnableQuoteToken | +82 | 0x25d53e0 |

The three 114-byte readers share unlinked bytes. At +35 they reference
0x6432570, 0x6432510 and 0x6431db0 respectively in witness order. Each
32-byte table has zero drop and size, alignment one and a RELATIVE
pointer at +24 to 0x25eb470. At +14 the 25-byte method references
the 24 bytes at 0x5f16ca spelling "tuple struct Unvalidated". These
data alone cannot distinguish the readers.

[objects.json](objects.json) preserves unmodified compiler code, masks
and frames. Across five callers, three readers and one shared formatter
there are nine complete target FDEs and seven distinct source hashes.
Zero raw-equal, nine relocation-qualified, 1,901 of 2,141 bytes equal
including all 1,889 fixed bytes. Placing just the five signed PC-relative
displacements raises agreement to 1,916. CIE and FDE records agree after
placement for every alternative. No LSDA. For cross-build stability only
the frame record offsets and CIE distance are removed after checking
the actual frames. No code bytes are removed.

The placements are diagnostics. No registry, ownership, denominator or
gate changes. Other operands including downstream calls and vtable
addresses remain masked. Full data and ELF identity remain open.

## Reproduce

From the repository root on Linux x86-64, use rustc 1.95.0, the offline
locked RE-010 dependencies, ThinLTO, overflow checks and save-temps.
The [offline log](offline.log) includes the source hashes, compiler
symbols and both comparisons.

~~~sh
p=research/work-items/RE-005-action-question-1873b30
for d in work/question-one work/question-two; do
  bash "$p/build.sh" "$d"
  python3 -B "$p/question.py" --objects "$d/target"
done
python3 -B "$p/question.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests/test_alt_action_deserializers_115.py
make verify catalogue-check
~~~

A six-unit direct trial with the second argument 6 to build.sh did
not reproduce the two complete symbol groups. One alternative kept
the same 607 and 1,400 byte witnesses. The second gave 1,004 and
1,132 bytes and lacked the same outlined first-field calls, so the
24-unit extractor rejected it. The prior [unit layout
packet](../RE-005-i3912-decoders-unit-layouts/) has a 578-byte
SettleQuestionArgs with the earlier types. Next determine whether
changing the settlement types alone can preserve that layout.
