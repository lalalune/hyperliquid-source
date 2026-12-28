# RE-001 #3914 · L1 reader data beyond the repaired record names

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only, base a8acb0a9348. No registration or gate change.

## Question and scope

Which other L1 functions in the [operand list](../RE-001-node115-l1-shared-binary-inventory/operands.tsv)
can we check from the compiler objects of the
[reader probes](../RE-001-i3914-reader-operands-115/)? The first 90
readers are excluded by address. This comparison uses global-votes,
trading-state and p05-second. It keeps the earlier names, vendor paths,
versions and optimization settings. The names and paths are fitted
inputs. The builds are MIT comparison probes.

[results.tsv](results.tsv) maps 183 whole functions to 79 compiler
records. Two independent builds produced the same [records](objects.json.xz)
and [log](replay.log). For every candidate, the extractor first compares
extent and fixed bytes, then unwind, then the contents behind the data
references. All accepted copies at an address must agree on their
record, including the normalized call names. The key hashes the extracted
code, fields, descriptors and frame. Different data can yield the same
instruction bytes. The sources list keeps alternatives with Rust symbol
hash suffixes removed. It does not establish a unique monomorphization.

| Comparison | Count |
| --- | ---: |
| Code bytes | 397,461 |
| Equal before filling fields | 371,706 |
| Equal outside 6,736 compiler displacements | 370,517 / 370,517 |
| Direct byte references | 708 |
| Compound objects | 1,290 |
| Jump table references | 138 |
| Calls, tails and code addresses checked for placement only | 4,600 |

Only the four bytes at each PC32, PLT32 or GOTPCREL operand are
excluded from fixed code. The placement check uses the node displacement,
then checks instruction form and destination. The CIE, CFA, personality,
LSDA and 2,018 exception sites agree under the repository parser. The
compound objects include 1,049 byte pointers and 263 method pointers.
For the latter we also check the full referenced body outside its own
compiler fields and compare its frame. That leaves its own destinations
open. The 14,035 signed table cells count the shared compiler section
once per enclosing function. Each selected offset leads to an instruction
boundary. Nine table loads into R13 precede a later dispatch sequence.
The check locates that sequence in the same body and does not prove
path feasibility or the value of every register on every path.

## Earlier results and controls

Against the [five-component audit](../RE-001-node115-five-operand-audit/)
the offsets account for 1,440 unrecorded operands, 16 placeholders,
eight source path or line differences and 547 previous agreements.
Another 125 operands are in functions outside that audit. The 16
placeholder rows confirm the [existing text repair](../RE-001-node115-five-expecting-texts/).
The old registry group included two others. The L1 inventory assigns
0x292ce10 to bridge and leaves 0x3c4d070 undecided. This packet claims
neither. No previous evidence was rewritten. Across this packet and
the first 90 readers, 2,525 of 5,517 historically unrecorded operands
are accounted for. The remaining 2,992 are outside these two comparisons.

The 17-byte SystemNonce reader at 0x276ab70 also matches a compiled
VoteTracker function on instructions and frame. The two 11-byte strings
at field +3 differ. The real wrong candidate is included and rejected.
The verifier also rejects a short frame, a one-cell change to the
ExtraAgent table at 0x1813d10 and a changed method body behind an
object reference at 0x18012a0.

## Offline reproduction

Run from the repository root with Rust 1.95.0 and Python with Capstone.

```sh
p=research/work-items/RE-001-i3914-reader-fields-115
d=$(mktemp -d work/fields.XXXXXXXX)
CARGO_BUILD_JOBS=3 python3 -B "$p/../RE-001-i3914-reader-operands-115/build.py" \
  "$d" global-votes trading-state p05-second
python3 -B "$p/verify.py" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_reader_fields_115.py
```

## First-hop code references

[edges.py](edges.py) also follows all 4,600 code references at their
actual relocations in the accepted compiler copies. It preserves every
distinct list of destinations for the same caller record. The two loads
at +343 in 0x2679b10 and 0x38a0fb0 load the allocator slot into R15.
Treating every GOT reference as an indirect call rejected both.

[Results](edges.tsv) have one row per operand. The [log](edges.log)
counts 3,385 references where every alternative agrees on the callee
extent, code outside its relocation fields and normalized frame. They
reach 682 distinct destinations covering 270,357 bytes, of which
246,737 are fixed. These overlap other work. Do not add them to the
caller byte count. Another 321 references name the allocator and 195
name the unwind import. Their slots or PLT entries are checked.

504 references have different callee sizes and 123 have differing fixed
bytes. The 72 mixed cases include 62 with at least one matching build.
Their candidates disagree so none count as matches. The last column
retains the candidate sizes, results and offsets of unequal fixed bytes.
The full unlinked records are in helpers.json.xz. This comparison leaves
the callees' own operands unresolved.

Run the following with the same build directory for a fresh comparison.

```sh
python3 -B "$p/edges.py" "$d"
```

## Following the JSON error calls

Why did the original objects give a 207-byte `peek_error` for a 102-byte
destination? Changing just the vendored memchr dependency from 2.8.3
to 2.8.2 in the two JSON reader probes splits out the 184-byte
`SliceRead::position_of_index` at 0x5c56920. Both it and the 102-byte
constructor match outside their compiler displacement fields, including
normalized frames. This suffices to reproduce the split. It does not
establish a unique dependency version. An earlier experiment forcing
the index helper out of line on 2.8.3 reproduced the constructor but
gave only 150 bytes for the helper. No inline override is used here.

[positions.tsv](positions.tsv) follows 108 calls from 12 of the first
readers and 254 from 49 of this batch. For each reader, extraction
requires a known probe and symbol, the original unlinked code and
frame, and matching data. The call at the stated displacement offset
must resolve to the constructor in those objects. The three node copies
agree on constructor code, but the landing pad at field +84 distinguishes
two implementations of dropping serde_json ErrorCode.

| Constructor | Calls | Cleanup | Bytes | Matching probe |
| --- | ---: | --- | ---: | --- |
| 0x1d75420 | 169 | 0x1daeb80 | 242 | trading-state |
| 0x3ef1a90 | 185 | 0x3f3c090 | 44 | p05-second |
| 0x5259050 | 8 | 0x525c020 | 242 | trading-state |

The [replay](positions.log) checks the constructor and index helper
operands, including the five read.rs locations, the unwind import,
and the memchr dispatch slots. It compares immediate Rust callees
outside their own four-byte relocation fields with frames. The matching
detector signatures behind the two slots have identical fixed code.
Their deeper targets and the leaf routines' own references remain open.
Thirteen fields have a second build with a different cleanup size.
Restricting 0x1ded290 to that build must fail. These results supplement
the previous comparisons and preserve their original extent failures.

Run with a fresh directory to compare the extracted records against
[positions.json.xz](positions.json.xz), or omit the directory in the
second command to replay without Cargo.

```sh
d=$(mktemp -d work/position.XXXXXXXX)
CARGO_BUILD_JOBS=3 python3 -B "$p/position_build.py" "$d"
python3 -B "$p/position.py" "$d"
```
