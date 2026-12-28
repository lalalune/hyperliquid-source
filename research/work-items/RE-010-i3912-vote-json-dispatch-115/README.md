# RE-010 #3912 · Two VoteGlobalAction JSON dispatchers and the settings they select

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d689ab37f42, synced to e3bf5f4ccd6. Static analysis and offline
Rust builds on Linux x86-64. No captured process execution.

## Why these four windows belong to action-wire

The [earlier study](../RE-001-i3914-tracker-modes-115/) established the
types at 0x46b79c0 and 0x46af290 using the named MessagePack variants.
[verify.py](verify.py) follows the other JSON path from QuorumStatus
0x289be20 at +0x163 to 0x2943460 and the object selector through
0x1df0720 to 0x287e450. The latter references 0x643f1a8. All 114 keys
agree in order with 0x6491fa8. The two 114-entry signed jump tables at
0x5fe17c and 0x5fe344 agree slot by slot with 0x7d9958 and 0x7d9b20
relative to the function starts. Each target is an instruction boundary.
There are seven distinct targets on the string path including rejection,
and 114 on the object path. This is the complete variant set of
VoteGlobalAction. R1 strong for both parents agrees with the
[earlier answers](../RE-001-node115-ownership-rules/answers.tsv).

| Rank | Action key | JSON result | Type | Child of 0x2943460 | Child of 0x4730610 |
| --- | --- | --- | --- | --- | --- |
| 104 | kkk | 124 | TwapSettings | 0x28e59c0 | 0x46b79c0 |
| 106 | mmm | 126 | TrailingStopSettings | 0x28dcd10 | 0x46af290 |

Both shorter children read all e, n, t and m variants. They use
0x643eda8 via one object and two string selectors, with two five-entry
tables per reader. Each Rust build uses distinct reader symbols at
the +0x1668 and +0x418 relocation fields. The old registry label at
0x28e59c0 named the other setting, with a warning. Either Rust child
alone has the same fixed code. The selector and typed parent edge
resolve the ambiguity. R1 probable for the shorter readers follows
the [T3 rulings](../RE-001-node115-ownership-rules/types.tsv). This
supersedes the R7 inference from UniqueKeyState callers for these
two bodies. All four original comparisons remain in prior_candidate.

For the 744-byte pair the interpreter checks 66 inputs per setting
at three levels, child, action and Q. The [396 results](offline.log)
match the [previous Rust answers and node cursors](../RE-001-i3914-tracker-modes-115/cases.json),
including 234 rejections. Error cursors compare the two node paths.
Success compares tag, active value and cursor. The prior interpreter
models positioned errors, release and copies. Six slot substitutions
are detected. No assertion about error text or arbitrary inputs.

## Code and unwind comparison

| #115 address | Bytes | Raw before placement | Fixed | Fields | Direct calls equal / checked |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0x2943460 | 6,707 | 6,010 | 5,991 | 179 | 86 / 123 |
| 0x4730610 | 6,707 | 5,994 | 5,991 | 179 | 56 / 123 |
| 0x28e59c0 | 744 | 657 | 656 | 22 | 6 / 9 |
| 0x28dcd10 | 744 | 657 | 656 | 22 | 6 / 9 |

The [objects](objects.json.xz) preserve Rust text, compiler offsets,
types and addends, data descriptors, referenced methods, direct-call
results and unlinked frame records. Two builds of each probe reproduced
the record. The ordinary trading-state probe reproduces 0x2943460.
For 0x4730610 it leaves four terminal DW_CFA_nop bytes missing. Changing
the probe library name to action_wire_json changes symbol order and
frame alignment and produces exact unwind. The source of the enum and
readers is unchanged. This says nothing about the original crate name.

All 13,294 bytes outside the 402 four-byte PC-relative fields agree.
The [descriptor comparison](../RE-001-i3914-reader-fields-115/) checks
476 table entries, 84 compound objects, eight byte references, 194
slices and four method bodies. We separately reconstruct each signed
displacement from the #115 destination, compiler addend and field
address. The [result](placed.bin) equals all 14,902 bytes. Changing
any one addend fails. The CIE, relocated FDE and exception tables agree
including padding. Calls and GOT slots use #115 placement. Of 264
direct calls into FDEs, 154 agree on fixed code and frame, and 110
differ in extent. The latter include both 805-byte children at the
second parent. External unwind and indirect calls are outside that
helper count. No recursive code identity, new function coverage of the
whole node or change to an acceptance gate.

## Reproduce from the repository root

~~~sh
p=research/work-items/RE-010-i3912-vote-json-dispatch-115
b=research/work-items/RE-001-i3914-reader-operands-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff - "$p/offline.log"
d=$(mktemp -d work/vote-readers.XXXXXXXX)
export CARGO_BUILD_JOBS=3
for i in one two; do
  python3 -B "$b/build.py" "$d/$i" trading-state
  python3 -B "$p/build.py" "$d/renamed-$i"
  python3 -B "$p/verify.py" "$d/$i" "$d/renamed-$i" | diff - "$p/offline.log"
done
python3 -B research/work-items/RE-010-i3912-action-wire-unwind-records/records.py --check
python3 -B research/work-items/RE-010-node115-action-wire-binary-inventory/inventory.py --check
~~~

Use Rust 1.95.0 and the vendored inputs named in the
[build recipe](../RE-001-i3914-reader-operands-115/build.py).
The linked probes need no execution. Regeneration with --write and
the two build paths writes only objects.json.xz and placed.bin.
