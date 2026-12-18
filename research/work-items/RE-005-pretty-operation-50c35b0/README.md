# RE-005 #3912 · OutcomeDeployOperation pretty JSON at 0x50c35b0

Action-wire, Linux x86-64 node #115. Target SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree f9c2f9dc7a. One complete .text FDE at ELF virtual addresses
[0x50c35b0, 0x50c5a81). Static analysis only. No captured program or rebuilt
writer was executed.

## Evidence

The [owned inventory](../RE-010-node115-action-wire-owned-inventory/)
associated all 13 names with this extent. E8 calls at 0x50c12a7,
0x50ccd07, 0x51208e0 and 0x5327f65 test rax on return. The word at rdi
selects the arm. The xor at 0x50c35d1 and cmovs at 0x50c35dc use the
low 63 bits of negative words and index 8 for nonnegative words. The
indirect jump at 0x50c35f1 uses signed 32-bit offsets from 0x91a194.
The comparison checks all 13 entries against compiler switch offsets.
The code assumes a valid enum. There is no bounds check for arbitrary
negative words here.

| Arm | Offset | Tag | Observed path |
| ---: | ---: | --- | --- |
| 0 | 0x43 | registerTokensAndStandaloneOutcome | 0x50ca430 |
| 1 | 0x511 | registerTokensAndQuestion | quoteToken +128, pairs +8 and +56, namedOutcomes +104, finish 0x5115a20 |
| 2 | 0x3bf | settleOutcome | 0x50bf960 |
| 3 | 0x427 | settleQuestion2 | question +56, outcomeSettlements +64 to 0x50379a0, pair +8 |
| 4 | 0x1da | changeOutcomeDescription | outcome +32, description to 0x51315b0 |
| 5 | 0x593 | registerAndAssociateNamedOutcome | question +112, args to 0x5131140 |
| 6 | 0x6a7 | changeQuestionDescription | question +32, description to 0x51315b0 |
| 7 | 0x4a9 | registerTemplate | 0x50c1800 |
| 8 | 0x7ee | registerTemplateGroup | 0x50c1800 at record base, +152 to 0x505e720 |
| 9 | 0x357 | registerStandaloneOutcomeFromTemplate | 0x50c9a90 |
| 10 | 0x7bc | registerQuestionFromTemplate | 0x50c9a90, namedOutcomeTemplateInstances via 0x51314e0 |
| 11 | 0xab | registerAndAssociateNamedOutcomeFromTemplate | question +64, namedOutcomeTemplateInstance via 0x5131410 |
| 12 | 0x2ef | setSubDeployers | 0x505a700 |

Five named variants open through 0x4fcde40 and finish through 0x51318d0.
The helper checks distinguish three 196-byte functions by their object
key literals. In #115 the singular and plural addresses are 0x91b4ac
and 0x91b48f, with lengths 28 and 29. The args key is at 0x459e68
and description at 0x91b46c. All four pass those keys to 0x510d230.
The parent makes 14 calls to this same key function. At 0x50c3703 the
little-endian 0x203a store emits colon and space. At 0x50c3711 the
writer is loaded again before the question at 0x50c3714. Six decimal
conversions call 0x4dfe400. Nonzero field results such as at 0x50c376f
take the return path at 0x50c4ec8. Success clears eax at 0x50c4ec6.
Depth +24 is checked before increment and decrement, with overflow
paths at 0x50c5a67 and 0x50c5a74. These observations concern output
formatting and do not establish input validation.

## Implementation and comparison

[build.sh](build.sh) uses isolated copies of the RE-010 rmp0814 harness
and its lockfile, the MIT action serializer, serde_core 1.0.229 and
serde_json 1.0.154. [fields.patch](fields.patch) adapts these under MIT.
Vendor notices remain in the copied trees. [probe.rs](probe.rs) roots a
borrowed Vec pretty serializer, a variable-length variant opening and a
second vector reserve type. The codegen choices and Question and Outcome
types are inferred. The local methods for first and final fields specialize
these particular variants. A private field getter lets the writer reborrow
the inner serializer before obtaining a nested value. The compact numeric
formatter is used only for the integer fields. Other writer implementations
satisfy library bounds and their probe-only numeric method is unreachable.
This probe is limited to this invocation.

An earlier build with dynamic final-field keys measured 9,489 bytes.
The equal-length control swaps the reborrow and getter. The object then
has 38 different fixed bytes in four runs starting at 0x50c441f, 0x50c49b4,
0x50c4a0a and 0x50c4c2f. For example, the fallback pair address calculation
moves ahead of the serializer load. [offline.log](offline.log) retains the
control hash and individual helper results.

Two clean ThinLTO builds agree on the 9,425-byte STT_FUNC, relocation
fields, helper comparisons and unwind. [bodies.bin](bodies.bin) is the
unplaced compiler body. It matches 8,652 bytes raw and 8,525 of 8,525
fixed bytes outside 225 four-byte fields with addend -4. There are 45 PC32,
152 PLT32 and 28 GOTPCREL fields. One relocation-qualified writer, zero
raw-equal writers. The CIE and CFI agree and neither writer has an LSDA.

[census.json](census.json) records the operands, destinations, table,
helper bytes and frame. The resolver uses candidates identified during
static inspection. It blanks the writer with both 00 and ff and reproduces
all bytes from the same assignments. It checks memcpy at 0x64df508,
three relative panic slots, 28 distinct literals, the switch and four
diagnostic records. Each individual destination moved by one and each
omitted relocation fails. The comparator also rejects first and last fixed
byte changes, placed endpoint changes and length changes of one byte.
The last four bytes are a relocation operand, so changing just the last
object byte would be invisible to a masked comparison.

## Limits

Local serde_json line and column pairs (2425,9), (750,18), (2033,9),
(2044,9) correspond by role to (664,42), (747,42), (2022,9), (2032,9).
The target records at 0x64a1eb8, 0x64a1f98, 0x64a1e70 and 0x64a1e40
share a relative path pointer to 0x449ad3. Paths and coordinates differ
from the probe. Only their role and destination are assigned here.

Twenty of 25 helper rows agree outside their own fields, including two
extensions mapped to 0x5b2c010. Five differ in length at 0x50bf960,
0x50379a0, 0x50c1800, 0x50ca430 and 0x50223c0. Their mapping relies
on symbols and call context. Generic identity, nested relocations,
helper unwind, diagnostic data identity and the rest of the ELF remain
open. No vtable operand was identified. No helper or twin credit and no
gate change. Next reconcile the namedOutcomes collection at 0x50223c0
with its 824-byte target and check the element writer it invokes.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, GNU binutils
2.42, Python 3.12 and locked offline dependencies. The release build uses
13 dependency codegen units and seven probe units.

```sh
d=research/work-items/RE-005-pretty-operation-50c35b0
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d --no-show-raw-insn --start-address=0x50c35b0 --stop-address=0x50c5a81 artifacts/node/115/hl-node
bash "$d/build.sh" work/aw23a
bash "$d/build.sh" work/aw23b
bash "$d/build.sh" work/aw23control control
python3 -B "$d/census.py" --builds work/aw23a work/aw23b work/aw23control
python3 -B "$d/census.py"
python3 -B tools/byte_window_overlaps.py
```
