# RE-005 #3912 · Compact Template writer at 0x50c2320

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base a8951b7625. Static analysis only. Addresses are ELF VAs.

## Observations

The complete .text FDE [0x50c2320, 0x50c2e43) receives direct calls
at 0x5008771 and 0x50087c6 in 0x5008730 and at 0x50c63b7 and
0x50c6c0c in the [operation writer](../RE-010-node115-action-wire-owned-inventory/)
at 0x50c5a90. The writer takes a record and a serializer reference.
It opens an object and emits id, role, nameAndDescription and keywordToHint
in that order. The id pointer and length are at record offsets 8 and 16.
The role test at 0x50c24ba reads offset 104. A nonnegative word
leads to standaloneOutcome and passes the role address to 0x5114e20.
The high bit alone selects question. The remaining valid case emits
questionOutcome with parent pointer and length at 120 and 128.
The pair starts at 24. The map at 72 feeds a 72-byte iterator on the stack.

Nonzero results at the side, pair and sequence calls propagate without
writing the final brace. At 0x50c27d0 a nonzero compound tag branches
to the error path with code 10. At 0x50c25ee the nested variant's
alternate tag leads to a panic. The comparison checks both GOT slots.

## Reconstruction and comparison

[probe.rs](probe.rs) models the layout with Text, a role enum, a pair
and an L1Map of Text to HintKind. The [pretty companion](../RE-005-outcome-template-50c1800/)
and all eight string operands support the identification. The nominal
source types and compiler partition remain inferences. [vec.rs](vec.rs)
specializes the locked serializer's Vec output, reserving before each
single-byte write. The parent prefix borrows the output through the
colon. The hint field preserves serde_json's raw token fallback.
Removing that fallback changes the compare and branch at offsets
1203 and 1205, even though keywordToHint is distinct from that token.
[control.py](control.py) rejects this equal-length build.

Two clean builds agree on the writer's STT_FUNC code, references, CIE,
CFI and absence of an LSDA. One relocation-qualified FDE, zero raw-equal
FDEs. [bodies.bin](bodies.bin) holds the unplaced compiler bytes.
2,652/2,851 match raw and all 2,615 outside the 59 four-byte operands
match. [census.json](census.json) records 10 PC32, 47 PLT32 and two
GOTPCREL fields, each with addend -4. No vtable operands observed.

[census.py](census.py) withholds the entire target writer under both
00 and ff while resolving destinations. The pretty writer supplies
all keys. The compact settlement writer gives the pair, side and escape
targets, and the instance writer gives reserve. The candidate sequence
callee at 0x5050fe0 has two calls each to the escape and 0x547bb00.
The latter's jump table at 0x926550 selects dateTime, date, string,
shortString, hlPerp, uInt and uDecimal in order. This checks the value
type independently of the withheld call. Candidate addresses were
selected during static analysis. This is a consistency test, not blind
discovery. After placement every byte agrees. Registration uses only
the compiler object. Each destination shifted by one, omitted first
mask, first and last byte damage and adjacent lengths fail.

## Limits

Only escape qualifies from this build among direct helpers.
The pair helper varies between 712 and 724 bytes versus 881 in #115.
Both records are retained. Side names (626 versus 864), sequence
(2,975 versus 1,569) and reserve (127 versus 142) also differ.
The node's panic location is serde_json/src/ser.rs line 768 column 42.
The probe uses line 2384 column 38. Slot bindings, literal bytes and
placement checks leave helper, diagnostic data and whole-ELF identity
open. No extra helper or twin credit, no gate change. Next compare the
two loop paths and empty iterator path in 0x5050fe0.

## Reproduce

From the repository root with rustc 1.95.0 (LLVM 22.1.2), Cargo's
locked offline dependencies, GNU binutils and Python 3.12. The
[build](build.sh) uses copies of the RE-010 rmp0814 harness, serde_core
1.0.229 and serde_json 1.0.154 under work/. ThinLTO uses 13 units for
dependencies and three for the probe. No built executable runs.
[offline.log](offline.log) contains the comparison and negative control.

```sh
d=research/work-items/RE-005-compact-template-50c2320
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d --no-show-raw-insn --start-address=0x50c2320 --stop-address=0x50c2e43 artifacts/node/115/hl-node
bash "$d/build.sh" work/ct16a
bash "$d/build.sh" work/ct16b
bash "$d/build.sh" work/ct16control control
python3 -B "$d/census.py" --builds work/ct16a work/ct16b
python3 -B "$d/control.py" work/ct16control
python3 -B "$d/census.py"
python3 -B tools/byte_window_overlaps.py
```
