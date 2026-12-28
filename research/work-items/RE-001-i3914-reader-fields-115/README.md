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

## Signature and agent tracker data

At 2c6e9222e13, can we account for the missing data operands of the
signature and agent readers and their keyed-map relatives, including
the thread-local loads inside the accessors? The existing search covered
three other builds. It rejected the 60-byte RandomState accessor because
two relaxable fields span seven bytes each. The previous jump-table
check admitted hoisting in R13 only. Both JSON agent readers hold the
table base in RBX from +0x12e to +0x1e4. The tracker comparison selects
these inputs separately, checks that dispatch and decodes each TLS
rewrite. The earlier 183-reader replay retains its original checks.

[The table](trackers.tsv) covers 33 additional addresses and 19 distinct
compiler records from seven builds. Their 781 data references include
674 classified as unrecorded in the earlier audit, nine outside the audit
and 98 already compared. The 683 additions break down as follows.

| Input | FDEs | Newly checked operands |
| --- | ---: | ---: |
| [Signature tracker](../RE-010-node115-signature-tracker-json/), including the UniqueKeyState reader | 7 | 176 |
| [Map defaults](../RE-001-node115-agent-map-default/), [sequence](../RE-001-agent-seq-180fd00/) and [JSON](../RE-001-json-agent-1ed1180/) agent variants | 8 | 386 |
| [Keyed map and row probe](../RE-008-node115-vendored-p02-decoders/), including matching copies | 18 | 121 |

* All 33 complete FDEs agree on 134,930/134,930 fixed positions. Raw
  equality is 135,443/144,914. The exclusions are 2,487 four-byte
  displacements and three instruction bytes at each of 12 GOTTPOFF
  sites. Those sites must load the original register with -1104.
  The TLS symbol is the Rust probe's RandomState key. The offset is
  observed in the node. There is no reconstructed TLS layout.
* [tracker.py](tracker.py) checks the 293 byte operands, 440 structured
  objects and 48 tables with 3,139 entries. These include 680 slice
  pointers and 99 method pointers. The 60-byte accessors must also
  have the two precise TLS rewrites and call an FDE start. The initializer
  itself is outside this check. The Expected formatter at 0x5c4f180
  matches in the same build. Unwind checks include 899 parent LSDA sites.
  Changing a TLS instruction, the thread offset or the main-agent key
  fails the check.
* [The first build](tracker-edges.tsv) resolves 1,694 code references.
  1,160 match 295 distinct Rust destinations on extent, fixed bytes and
  unwind. 210 reach the allocator and 131 imports. 177 differ in extent
  and 16 in body. For example +4588 in 0x4a92560 reaches 0x47e7620,
  whose matching 3,026-byte sequence body comes from the separate seq
  build. The parent build gives 3,055. Type and source identity do not
  follow from identical fixed instructions.
* [The second build](tracker-io.tsv) keeps all 33 parent records fixed
  and takes the I/O error destructor's address in the two MessagePack
  drivers through [KeepIo](../RE-001-i3914-reader-operands-115/keep_io.rs).
  It resolves all 16 body differences and three extent differences,
  including the seven references to 0x30273d0, but loses 30 previous
  matches. The table lists all 49 changed comparisons. No combined
  build claim or gate change follows.

### Reproduction

[tracker_build.py](tracker_build.py) stages the existing Rust probes in
fresh directories. It uses the five-record corrections for p05, vendored
serde_json 1.0.152 for JSON readers, and the node's observed vendor paths.
The locked agent build drops the unused foldhash dependency of 1.0.154.
Rust 1.95.0, Linux x86-64, release with overflow checks and ThinLTO.
[tracker_agents.sh](tracker_agents.sh) applies the existing pending-set
and JSON variants. The second JSON reader uses the same five default
sites and separate random initializer as the earlier JSON experiment.
[The inline decisions](tracker-inline.txt) use the new mangled names from
LLVM inline remarks with the cold threshold 56. The disambiguators
changed along with the dependencies. The decisions and remapped paths
are fitted inputs. The verifier removes compiler hash suffixes and
terminal numeric .llvm suffixes from symbol labels after binding the
object references. No captured program is run.

~~~sh
p=research/work-items/RE-001-i3914-reader-fields-115
d=$(mktemp -d work/tracker.XXXXXXXX)
e=$(mktemp -d work/tracker-io.XXXXXXXX)
python3 -B "$p/tracker_build.py" "$d"
python3 -B "$p/tracker_build.py" "$e" "$d"
python3 -B "$p/tracker.py" "$d" "$e" | diff - "$p/trackers.log"
python3 -B "$p/tracker.py" | diff - "$p/trackers.log"
python3 -B -m unittest discover -s tests -p test_l1_shared_reader_fields_115.py
~~~

## RE-001 #3914 · quorum status, vote values and price points

The Linux x86-64 node #115 target is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the two field names in a MessagePack reader identify its generic arguments?
For the eight `UniqueKeyState` readers, each accepted body has four possible
source instantiations. Every candidate gives the same `qst` and `vts` data.
The parent code and these fields alone cannot distinguish them.

For the five 6,374-byte readers the rel32 fields at +871 and +1181 lead to
the same enum decoder in each reader. Four of these destinations match the
564-byte Rust candidate including its frame. Follow the call at +107 of that
decoder. In the 328-byte inner readers the LEA at +153 supplies the type
name, and the immediate at +164 gives its length. Both compiled and node
literals and lengths agree for these paths.

| Reader | Enum | Inner reader | Literal | Inferred quorum value |
| --- | --- | --- | --- | --- |
| 0x1b22ea0 | 0x17b44a0 | 0x2889ec0 | 0x5ef11e | L1Hash |
| 0x1b57560 | 0x17b85c0 | 0x288a010 | 0x5ff785 | AbciDigest |
| 0x4a0c190 | 0x478dad0 | 0x535b0a0 | 0x924efc | AbciDigest |
| 0x4b00e60 | 0x47899f0 | 0x535b520 | 0x9362b4 | L1Hash |

The opposite 328-byte reader misses exactly byte +164. Both Hash32 candidates
give 497 bytes. At 0x31942c0 the first hop is 0x2f363b0, 635 bytes, so the
second hop is left unassigned. This comparison also leaves the three
4,851-byte readers ambiguous. It gives no independent identification of
the key or signature types in the vote map.

`votes.tsv` covers these eight, three `Point` readers with fields `o` and `p`,
and twenty `ValueState` readers and sequence visitors. The 31 FDEs total
89,641 bytes. The 84,549 fixed bytes exclude only the four bytes per compiler
relocation. Raw agreement is 84,754 bytes. All parent frames, 385 LSDA sites,
4,077 table entries, 59 object method references and 240 slices are checked
as in the tracker comparison. Of 439 data operands, 144 had already been
checked and 295 were unrecorded in the original audit. Swapping `qst` for
`vts` fails despite the common length.

The parent grouping ignores Rust call names. `votes.json.xz` retains the source
alternatives and both levels of the enum paths. `vote-helpers.json.xz` retains
the distinct first-hop symbol and code lists. `vote-edges.tsv` reports all
834 placements, including 617 matches at 162 destinations. The 12 unwind
differences all reach 0x46dd7f0. The 19-byte function matches outside the
GOT field, but the object has eight zero CFA bytes and the node has four.
The ten mixed results, 88 extent differences and 24 body differences remain
open. Import and allocator destinations are checked separately. The nested
probe does not resolve other relocations in its helpers. No ownership,
registered byte coverage or full-scope gate changes follow from this work.

Run from the repository root. The build reuses the locked global vote,
pair context and JSON row harnesses and the foundation vote pair source.
It captures Rust 1.95.0 ThinLTO objects before linking. The jemalloc override
skips the native archive build. No captured program or harness is run.

```sh
p=research/work-items/RE-001-i3914-reader-fields-115
d=$(mktemp -d work/vote-readers.XXXXXXXX)
bash "$p/votes_build.sh" "$d"
python3 -B "$p/votes.py" "$d"
python3 -B "$p/votes.py"
python3 -B -m unittest discover -s tests -p test_l1_shared_reader_fields_115.py
```

## RE-001 #3914 · Context and Debug wrappers

The five-byte names `Nonce` and `Round` illustrate a risk in this inventory.
The compiled reference formatters have identical pre-link code. Only one
literal agrees at each address. The replay rejects the swap and rejects four
additional zero bytes on the CFA program.

The 810-byte Context formatter at 0x27726a0 uses nine method tables. At
+155, +172 and +253 the rel32 fields reference tables for Round, Time and
SystemNonce. Their entries at +24 go to 0x27876b0, 0x2786fb0 and 0x2787580.
Both formatting branches of SystemNonce call 0x2c7c910, the Nonce reference
formatter, whose own two calls go to the 421-byte unsigned integer formatter
at 0x24a6610. The outer Time calls 0x26a11e0, itself a Time formatter.
It calls the 527-byte date and 566-byte time formatters of chrono 0.4.38
via slots 0x64e1158 and 0x64e1160. This explains the two levels in the
derived Debug output. The module name `clock` is local to the model.

The five ConsensusTxHash formatters lead to 0x292c620 or 0x57d1260. Each
is 61 bytes and takes the address of 0x5bb77e0, a 163-byte LowerHex method.
A plain byte array produced a 5,551-byte helper in the first trial. Using
primitive-types 0.12.2 H256 accounts for the short Debug implementation,
the alternate hexadecimal format record, the prefix, the zero-padded
per-byte format record and the next 96-byte method at 0x5bb92e0.

All counts below refer to node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The 15 owned FDEs account for 109 previously unrecorded data operands.
They total 4,927 bytes with 4,387 raw matches and 4,375 fixed bytes. The
six further FDEs in `formats.tsv` follow method and code references, with
no ownership claim. They contribute 1,191 bytes and 23 data operands
outside that count. Only four bytes per relocation are excluded. All 59
method entries and 42 code references in these 21 bodies have matching
target extents, fixed bytes and frames. Callee-internal fields beyond
these 21 bodies remain open. There is no additional registered coverage.

The harness takes the addresses of the formatters for values and references,
including the boolean used by Context. That affects code partitioning.
Rust 1.95.0 with two units for the probe and one for chrono gives agreement
in a single build. Four units without the chrono override left different
CFA padding for the hash formatter. Sixteen units changed the inner Time
call from 392 to 296 bytes. The Cargo tests exercise the reconstructed
formatters only. No runtime output was obtained from the node.

```sh
p=research/work-items/RE-001-i3914-reader-fields-115
d=$(mktemp -d work/format.XXXXXXXX)
bash "$p/debug_build.sh" "$d"
python3 -B "$p/formats.py" "$d"
cargo +1.95.0 test --offline --locked --manifest-path "$p/debug/Cargo.toml" --target-dir "$d/tests"
python3 -B -m unittest discover -s tests -p test_l1_shared_reader_fields_115.py
```

## RE-001 #3914 · second map of ValueState

Target Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [sequence study](../RE-001-foundation-value-seq/README.md) left two
20-byte key assignments unresolved. The size of the second row cannot
distinguish them. The call chain from the outer reader can.

For the 5,464-byte readers, rel32 fields +518 and +2484 both point to
the same 2,073-byte map reader. For the 5,526-byte control the fields are
+523 and +2497. Follow the map's +484 call, then the sequence visitor's
+279 call. Offsets here denote the displacement, one byte after E8.

| Outer | Rows | Sequence | Tuple | Inferred second map entry |
| --- | --- | --- | --- | --- |
| 0x1ab4fb0 | 0x18c7950 | 0x2802e20 | 0x1b66020 | (User, ()) |
| 0x333a320 | 0x318d340 | 0x37895f0 | 0x32b9910 | (CValidator, ()) |
| 0x4a5f2b0 | 0x48d96f0 | 0x59b2f30 | 0x4a41290 | (User, ()) |
| 0x198fa70 (control) | 0x1af3350 | 0x27e7af0 | 0x1b10970 | (CValidator, ()) |

The two CValidator tuples have 2,995 bytes. Both load the ten-byte literal
`CValidator` and call a 989-byte visitor. The two 3,122-byte tuples match
the [pair-context model](../RE-008-alt-pair-contexts/README.md) of User.
Here the derived User contains an Address over primitive-types 0.12.2 H160.
The 2,078-byte reader reached at +534 and the 288-byte visitor one call
deeper match the impl-serde path. The 1,740-byte unit reader matches from
all four tuples. The User name remains inferred. The reference at +279
in 0x59b2f30 is checked by a separate instruction walk because the node's
855-byte body differs in length from the 859-byte candidate. No match for
that intermediate function is claimed. The outer bodies alone accept the
wrong key assignment. Both wrong tuple sizes and the altered CValidator
literal fail replay.

The five counted parents include the signature-valued pair 0x1c1d0b0 and
0x49e6630. Their parent records account for 27,312 bytes, 25,859 raw matches
and 25,792 fixed bytes, excluding four bytes per relocation. Both builds
check the same 115 previously unrecorded data operands, 1,215 table entries,
10 methods and 130 LSDA sites. Count these once. The control and the
13 nested records receive no additional inventory credit.

`values_build.sh` stages the existing locked sequence model and uses the
vendored primitive-types dependencies. The two builds exercise different
consuming tree walks, on User and CValidator respectively. Only the latter
also takes the address of the I/O error destructor. The normal build checks
236 Rust references, misses four at 0x333a320 and checks 20 allocator
and five import placements. The second matches the four but loses 16 on
the other readers. The raw differences and complete candidate fields are
preserved separately. The comparisons do not establish a single combined
link, other outgoing calls in the helpers, or new registered coverage.

```sh
p=research/work-items/RE-001-i3914-reader-fields-115
d=$(mktemp -d work/value-rows.XXXXXXXX)
bash "$p/values_build.sh" "$d"
python3 -B "$p/values.py" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_reader_fields_115.py
```

## Hyperliquidity default guard, RE-001 #3914

On node #115, 13 sites across eight readers load the 12-byte date at
0x464984. The indirect call through 0x64e1268 resolves to the 168-byte
timestamp conversion at 0x1567990. The reconstruction of this helper
matches its instructions and frame when compiled alongside a consumer
that divides by 3,000. The static interpreter starts at each address
load, follows that call and returns to the actual division and period
assignment. The result is 31,536,000,000 Unix milliseconds (1971-01-01
UTC), hence last_bucket 10,512,000 and bucket_millis 3,000. The +4161
sites also save the quotient at stack offset 0x130. Changing the period
to 3,001 in each interpreter overlay independently fails the result check.

The separate Rust probes use the Hyperliquidity model from
RE-001-hyperliquidity-1a5d780. Each of three builds accepts eight cases
across JSON and MessagePack maps and sequences. Omitting the guard uses
the default and supplying [7,11] preserves both values. Fourteen malformed
cases exercise missing required data, null, zero period, truncation and
duplication. Only these locally built readers run on the fixtures.

The Hyperliquidity, Range and vector comparisons cover 12 distinct FDEs,
38,163 bytes, 35,529 raw matches and 35,423 fixed bytes after excluding
four bytes per relocation. They check 237 LSDA sites, 1,404 table entries,
16 methods and 191 data operands including 189 previously unrecorded.
The builds use vendored memchr 2.8.2 for the JSON position path.
Of 494 primary code references, 344 match Rust helpers, 68 resolve to
allocator operations and 17 to imports. Retain 43 frame differences
(four trailing zero CFA bytes on 19- and 938-byte helpers), 14 extent
differences and eight body differences. All eight body differences at
0x3090750 resolve in the alternate KeepIo build with unchanged caller
code and data. Its 66 references are listed separately in hyper-edges.tsv.
These are separate compiler contexts. No combined-link or additional
registered coverage claim follows.

```sh
p=research/work-items/RE-001-i3914-reader-fields-115
d=$(mktemp -d work/hyp.XXXXXXXX)
bash "$p/hyper_build.sh" "$d"
python3 -B "$p/hyper.py" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_reader_fields_115.py
```

## Which digest tracker does each JSON reader serve?

Static #115 follow-up on b60e533502b. The [eight readers](state.tsv) comprise four
`ValueState` readers and two copies each of the `RawSignatureTracker` and
`QuorumStatus<DestinationAndUsd>` readers. The replay compares 24,637 fixed bytes in
26,833 bytes of complete frames, with 222 exception sites. Only four-byte ELF
relocations are excluded from the fixed count. All 142 data fields agree with
compiled objects, including 140 previously unrecorded and two previously equal.
This includes two jump tables with ten entries in all. The replay checks 22
vtable methods and follows the six RIP-relative strings in the 25-byte formatters.

The [build](state_build.py) takes the [state reader harness](../RE-001-node115-state-json-readers/)
with the [tracker edits](../RE-009-node115-abci-tracker-json/harness.py), serde_json 1.0.152
and memchr 2.8.2. The original and a Serde rename alone both emit
`struct VoteTrackerInner with 3 elements` (39 bytes). Both have the right instructions,
relocation offsets and frame for **both** 4,309-byte copies. Both first fail at
+2628. The same error string occurs at +2806 and +3165. Renaming the Rust type gives
`struct RawSignatureTracker with 3 elements` (42 bytes, slice at 0x6422998) and
`struct RawSignatureTracker` in the formatter reached through the vtable at +3314.
This follows the identifier used by the vendored serde_derive 1.0.229 in
`de.rs` and `de/struct_.rs`. Other source spellings that give the same diagnostic
remain possible.

The two compiled digest variants have the same caller code and data. The caller
comparison abstracts digest-specific call names. [The archive](state.json.xz)
keeps both lists of symbols and callee records. Their five distinguishing names
at offsets 2088, 2099, 2357, 4028 and 4252 do not distinguish the generated helper
bodies. Of [407 references](state-edges.tsv), 313 match 51 helper destinations
outside their own relocations. 39 resolve to the allocator and 12 to imports.
38 have different extents and five have different bodies. Helper relocations
remain open.

| Probable type | JSON tracker | JSON key | MessagePack tracker | MessagePack key | Add vote |
| --- | --- | --- | --- | --- | --- |
| AbciDigest | 0x1e68620 | 0x1ec5fb0 | 0x17c5510 | 0x1b57560 | 0x28b2f10 |
| L1Hash | 0x1f89dd0 | 0x1e69700 | 0x17c1b80 | 0x1b22ea0 | 0x28aeac0 |

[Direct calls](state-paths.tsv) give the inference. The JSON and MessagePack row
readers converge on 0x2d9b640 in the first family and 0x2da32f0 in the second.
Two calls below that, they converge with the [vote insertion](../RE-001-i3914-digest-vote-pair-115/)
paths at 0x1d3c480 and 0x1cdc740 respectively. Both paths through the MessagePack
key's quorum field lead to a 328-byte reader loading the literal at 0x5ff785 or
0x5ef11e. Swapping either reader, the vote routine or the expected string fails in
both directions. The labels depend on specialization by type along these paths.
Helper reuse across unrelated types remains possible. No owner or registry change.

Replay the [offline result](state.log) directly with `state.py` or rebuild all three
variants in a fresh directory.

```sh
p=research/work-items/RE-001-i3914-reader-fields-115
d=$(mktemp -d work/digest.XXXXXXXX)
python3 -B "$p/state_build.py" "$d"
python3 -B "$p/state.py" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_reader_fields_115.py
```

## The two JSON UniqueKeyState readers

Follow-up on 2c8b830a383. The [key readers](keys.tsv) reached above, 0x1e69700
and 0x1ec5fb0, give 7,378 bytes in two complete FDEs. Each has 3,381 fixed bytes,
77 four-byte relocation fields, 32 exception sites, 19 previously unrecorded data
fields and three vtable methods. The visitor at +2929 leads to a formatter that
loads `struct UniqueKeyState`. The [replay](keys.py) compares that nested string,
both frames and all 38 data references. The two tracker roots are repeated controls.

The [p05 control](../RE-001-node115-vendored-p05-json-access/) gives the same
unplaced key instructions, relocation positions and frames with Hash32, Validator,
NoVoter and either unit or Signature. Its two calls at +750 and +945 lead to an
811-byte quorum reader. In #115 they reach the same 820-byte function in each
copy (0x289aae0 or 0x289b4a0). Adding a by-value traversal of each digest's
map of ValueState rows to the preceding named build gives the key instructions
**and** that 820-byte reader outside its relocations. The two drop symbols at
+3546 name the respective digest, CValidator, Validator and Signature. The
callees support this model without deciding the order of the two digests.

[All first-hop comparisons](key-edges.tsv) include four variants of the typed
readers. Each gives 204 matches, 28 allocator calls, ten imports and 12 length
differences among 254 references. The length of the intervening L1Map reader
varies as follows. The target length is 1,809 bytes for all four.

| Change from the named probe | Tracker map | Key map |
| --- | ---: | ---: |
| walk, by-value traversals | 2,604 | 2,798 |
| noinline, separate visitors and corrected map diagnostic | 1,812 | 1,812 |
| reference, also retain the I/O error destructor by address | 1,818 | 1,818 |
| second, keep the reference and use a second visitor consumer in place of the inline attributes | 1,816 | 1,816 |

The last variant follows the [small-map probe](../RE-002-node115-elf-json-small-map/).
Both the compiled and target map readers call their sequence and object visitors
at fields +242 and +566. At +754, after parsing a string, #115 compares a
four-byte discriminant in memory. This build loads eight bytes and compares in
a register. None of the four map readers is credited. An additional single
codegen unit build lost key coverage. Moving the second uses into the driver
crate produced 2,607 and 2,798 bytes.

The eight visitors account for 5,804 bytes (5,292 fixed), 64 exception sites
and eight data references. The [visitor comparisons](key-visitors.tsv) include
all candidates with the same code, frame and data. Caller keys omit specific
callee names, which remain in the separate edge lists. The compiler paths
in [the archive](keys.json.xz) bind each typed reader through its L1Map code
to the two visitor records. Crossing the visitors fails. Of their 120 outgoing
references, 66 match, 16 resolve to imports and 16 to the allocator. Eight have
body differences, four have different lengths and ten have mixed verdicts.
This is support for the L1 paths, with no ownership transfer or gate change.

Two fresh directories reproduced the [offline comparison](keys.log).

```sh
p=research/work-items/RE-001-i3914-reader-fields-115
d=$(mktemp -d work/keys.XXXXXXXX)
python3 -B "$p/state_build.py" "$d" p05walk walk noinline reference second
python3 -B "$p/keys.py" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_reader_fields_115.py
```

## VoteGlobalAction and the two time maps

RE-001 #3914, same #115 digest, base ff3936bc1ee. The five owned readers in
[nested.tsv](nested.tsv) recover 74 data fields from the binary inventory.
The other rows are controls and callees with no ownership credit. The five
readers have 15,155 bytes, 14,005 raw equal, all 13,939 outside the compiler
fields equal, 118 LSDA sites and matching frames. The comparison checks the
actual contents of the data references. [Call results](nested-edges.tsv)
separate fixed instructions and frame matches from imports, allocator references
and negative results. Calls inside those callees remain open unless traced here.

At `0x30cbcf0`, the earlier [time reader](../RE-001-node115-residual-time-votes/)
inferred Address from row size. Four builds reproduce the same 5,464 bytes
outside fields and the same unwind. The two 2,073-byte readers reached via
+518/+2484 and +719/+952 lead to different map and sequence visitors.
[Follow their actual compiler relocations](nested-time.tsv) to separate them.

* The first map visitor at `0x37312e0` references `NoVoter` at `0x7c8a90`.
  The Rust map body is 434 bytes against 426. Its sequence sibling reaches
  the 1,700-byte tuple visitor, then a 484-byte NoVoter reader.
* The second map visitor at `0x375a7c0` loads `CSigner` at `0x7c957b` and
  `Time` at `0x459f78`. The Address wrapper and CSigner builds agree on
  the 802-byte map code and frame but only CSigner supplies the right key
  literal at +243. The wrapper uses the harness's existing CSigner(Address)
  and derives Deserialize for Address over H160. This identifies a wire
  name and a compatible model. It cannot prove the original Rust type.
* The unwrapped Address control gives a 1,224-byte map and a 2,716-byte
  tuple against 802 and 3,139. The CSigner tuple reaches an equal 2,078-byte
  length visitor. Omitting the KeepIo driver changes the two cleanup bodies
  and produces 455 bytes for the NoVoter reader. The CSigner row constructor
  at `0x3cc5490` still has 447 bytes against 444.

The JSON key reader at `0x1f38bd0` reuses RBX for its four-entry dispatch.
Both quorum calls reach `0x289be20`. That reader and `0x3678140` match
the same 931-byte compiler record, but +356 reaches different action visitors.
At `0x2943460`, all 43 data fields and 228 table entries agree and so does
the frame. At `0x4730610`, the data and fixed instructions agree while the
node has four extra trailing zero CFA bytes. The latter remains an unwind
failure. Three JSON map destinations from the key reader and `0x1f551f0`
also have unequal extents. See [the offline log](nested.log).

Reproduce from the repository root using the existing locked Rust harnesses
and flags in [nested_build.py](nested_build.py) and [values_build.sh](values_build.sh).
Two independent output directories reproduced the archived function records.

```sh
p=research/work-items/RE-001-i3914-reader-fields-115
d=$(mktemp -d "$PWD/work/nested.XXXXXX")
python3 -B "$p/nested_build.py" "$d"
python3 -B "$p/nested.py" "$d" | diff -u "$p/nested.log" -
python3 -B -m unittest tests.test_l1_shared_reader_fields_115
```
