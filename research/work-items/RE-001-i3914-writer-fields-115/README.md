# RE-001 #3914 · L1 JSON writer keys and locations

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 1fb23208869. Static comparison only. No gate or registry change.

## Question

What did the compiler put behind the data references of the 98 functions
common to the [L1 operand gaps](../RE-001-node115-l1-shared-binary-inventory/operands.tsv)
and the struct serializer probes of [wave 2](../RE-001-node115-first-party-serialize-wave2-census/),
[wave 3](../RE-001-node115-first-party-serialize-wave3-census/) and
[wave 4](../RE-001-node115-first-party-serialize-wave4-census/)?

[verify.py](verify.py) selects by the earlier unlinked code digest and
Rust symbol without the hash suffix. The 13 compiler bodies reproduce
61,451 caller bytes across the copies. 54,965 bytes agree before placement.
All 54,555 outside 1,724 four-byte PC32, PLT32 and GOTPCREL fields agree.
The CIE, CFA, personality, LSDA and sites agree under the repository unwind
parser. The verifier checks each displacement against the node instruction,
uses the observed destination and compares the compiler referent separately.
This does not recover independent link placement.

## Data results

[fields.tsv](fields.tsv) records 332 literals including 30 escaped newlines
and 52 unreachable diagnostics. All agree in both builds. The 242 location
objects contain the path and line and column of serde_json/src/ser.rs.
With the path mapped to the target vendor directory the original 1.0.140
build still misses all 242. The 1.0.152 build agrees on every object.

| 1.0.140 | 1.0.152 and node | References |
| --- | --- | ---: |
| 2034:9 | 2022:9 | 97 |
| 2044:9 | 2032:9 | 93 |
| 662:42 | 664:42 | 52 |

The lock update also replaces ryu with zmij. These results do not identify
a unique dependency version. Names and layouts already fitted in the
censuses remain assumptions. At all 21 HardforkHashTracker copies a second
compiler function has identical code and frame but points to `vas` instead
of `vks` at +87. The verifier rejects that real alternative.

Six offsets had prior agreements. The other 568 were unrecorded in the
[five-component audit](../RE-001-node115-five-operand-audit/). Together
with the [first](../RE-001-i3914-reader-operands-115/) and
[second](../RE-001-i3914-reader-fields-115/) reader batches this accounts
for 3,093 of the 5,517 historical gaps. 2,424 are outside these comparisons.

## What the calls establish

[calls.tsv](calls.tsv) keeps all 1,150 code references. 803 lead to
17 destinations matching the compiled callee size, fixed bytes and
normalized frame. The callee comparison excludes its own four-byte
compiler displacements and leaves its destinations open. Another 93
references use the memcpy import slot. The other 254 reach 160 targets
with different extents. These include 192 serialize_entry calls and
62 references from the probes' stand-in field types. The names in the
table describe the probes. For instance the four keys directly visible
in 0x2897360 omit a fifth field handled at 0x293aa60. Its key is
[user_to_pending_agent_removals](../RE-010-i3919-exchange-serialize-field-pretty/).
The 81-byte stand-in does not reproduce that 201-byte callee.

## Offline checks

Run from the repository root with Rust 1.95.0, a populated offline Cargo
cache, Python, NumPy and Capstone. [comparison.json.xz](comparison.json.xz)
contains the unlinked records for both builds. Two runs reproduced the
records and the [log](offline.log). Omit the directory from verify.py
to replay the archive alone. No captured binary runs.

```sh
p=research/work-items/RE-001-i3914-writer-fields-115
d=$(mktemp -d work/writers.XXXXXXXX)
CARGO_BUILD_JOBS=3 bash "$p/build.sh" "$d"
python3 -B "$p/verify.py" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_writer_fields_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Typed Context follow-up

What replaces the 13 stand-in calls per Context writer, including the
field with no key literal in the caller? [context.rs](context.rs)
derives Serialize with a two-u64 Hardfork, Option of u64 for tx_index,
the Round and SystemNonce newtypes, chrono 0.4.38 NaiveDateTime inside
Time, a boolean and unsigned numbers. The
[decoder evidence](../RE-008-context-values-115/) supports those choices.
VoteStatus is an artificial second use of Round and bool to retain
shared serializers. Without it both fields went through separate helpers
and the borrowed-buffer writer measured 768 bytes. The 796-byte version
in that experiment used a different buffer layout.

| Caller | Nested Hardfork | system_nonce field | system_nonce entry | Time entry |
| --- | --- | --- | --- | --- |
| 0x276a740 | 0x274b9b0 | 0x282cb30 | 0x25ac7f0 | 0x25a1b50 |
| 0x4d92d00 | 0x4d6dbf0 | 0x4e0aad0 | 0x5089650 | 0x508f390 |

At +563 the compiler calls a 55-byte serialize_field. Its +11 reference
is the missing 12-byte key, and +21 tails to serialize_entry. It passes
a reference. The [other convention](../RE-010-i3919-exchange-context-serialize/)
at 0x421d730 agrees in extent but differs at +556, loading a value
instead of computing an address. That control must remain distinguishable.
With itoa 1.0.19 the u64, Round and tx_index entries measured 275, 268
and 363 bytes. The [locked](context.lock) 1.0.11 build reproduces 258,
251 and 354 bytes respectively and the 322-byte unsigned integer helpers.

[context.py](context.py) follows the actual object symbols to depth three
and resolves the corresponding [node fields](context.tsv). Both 812-byte
roots and the targets of all 40 Rust calls from them match. Across the
whole comparison 47 distinct destinations match over 12,145 bytes.
10,909 bytes agree before placement and all 10,817 outside four-byte
compiler operands agree, with normalized frames. The check inspects
67 byte operands, 36 compound objects and eight GOT data loads. It checks
the import names and observed allocator bindings but leaves external code
and the outgoing references of four terminal bodies open. This is an
alternative build for the same addresses. It leaves the original 254
size failures intact in calls.tsv. No bytes are added to the registry.

Two calls per writer reach a 316-byte timestamp collect_str at 0x2506190
or 0x4fcd720. The compiler instead emits 306 bytes. The node checks for
null before each of the two calls dropping an IO error. The comparison
build delegates both checks to a drop of Option of IO error. Varying
codegen units or adding IO uses did not resolve this. The
[compiler records](context.json.xz) retain both the mismatch and all
matches. [Comparison log](context.log).

[streams.py](streams.py) interprets the two node writers including
collect_str, with preallocated output, a memcpy hook and a hook for
fmt::write at 0x64df6f0. It checks the method and table, follows the
pointers to +96 and +108, and supplies text for just the two timestamp
fixtures. This tests the field selection, quoting and framing. Timestamp
formatting, IO errors, allocation and unwinding are outside this test.
Each path agrees exactly with [60 Rust streams](vectors.jsonl.xz) from
[context_vectors.rs](context_vectors.rs), crossing both nonce modes,
absent and present tx_index and 15 integer boundaries. Changing the
hardfork_height load from +16 to +40 in interpreter memory produces the
wrong height while leaving all other output unchanged. [Log](streams.log).

Two clean offline builds reproduced both archives. This runs only the
local synthetic Rust vector generator. The node remains interpreter input.

```sh
d=$(mktemp -d work/context.XXXXXXXX)
CARGO_BUILD_JOBS=3 bash "$p/context_build.sh" "$d"
python3 -B "$p/context.py" "$d"
python3 -B "$p/streams.py" "$d"
```

## TT settings inside the shared vote tracker

The [tracker replay](../RE-001-i3914-tracker-oracle-115/) reaches the
899-byte writer at 0x46b4230. The [first probe](../RE-001-i3914-oracle-pretty-46b4230/)
used local helpers. The [action-wire placement](../RE-010-i3912-oracle-pretty-115/)
already covers this address. Can real serde_json helpers produce those same
instructions, including the source locations, escapes and nested calls?

[oracle.rs](oracle.rs) uses serde_json 1.0.152 with raw_value, a Vec writer
and PrettyFormatter. The comparison uses the Context build and lockfile above.
The former Context-only extractor selected an 812-byte symbol and checked a
specific nonce mismatch. Its oracle case selects the 899-byte writer and
requires every visited body to match. The default still checks both Context
roots and both timestamp differences.

* Explicitly retaining the initial compound discriminant gives the two
  zero comparisons after n and k. Testing the Map variant directly gave
  equivalent comparisons with 1 and inverted branches, four different bytes.
  Returning Result from the bool helper also retains the two-byte success
  return. These are source choices for this reconstruction.
* The parent has 799/899 raw positions equal and 795/795 outside 26 compiler
  relocation fields. Its five keys, unreachable message and both source
  locations agree, including ser.rs lines 664 and 2022. The 18 call operands
  reach ten distinct matching Rust bodies. They include string escaping
  at 0x46708b0 and both numeric and boolean entries at 0x466e880 and 0x4651d20.
* Through three levels, 23 complete functions agree on extent, 4,177/4,177
  fixed bytes and decoded unwind records including LSDA sites and filters.
  Raw equality is 4,203/4,653. [oracle.tsv](oracle.tsv) lists the expanded
  edges. The four final bodies have no further operand checks. Imported
  functions and allocator addresses stop the walk. The comparison uses
  observed node destinations and remapped vendor paths. It does not recover
  the node link layout or justify another registry entry.
* [oracle_vectors.rs](oracle_vectors.rs) compares the outlined writer to
  derived Serialize. [oracle.py](oracle.py) checks all 144 results against
  interpreted #115 instructions with only memcpy hooked. The cases include
  all four mode states, absent and maximal integers, empty strings, quotes,
  a backslash, control characters, UTF-8 and both nullable flags. Changing
  the source column or the first byte of the boolean helper fails comparison.
  The bounds checks cover the preallocated success path only.

~~~sh
p=research/work-items/RE-001-i3914-writer-fields-115
d=$(mktemp -d work/oracle.XXXXXXXX)
bash "$p/context_build.sh" "$d" oracle
python3 -B "$p/oracle.py" "$d"
python3 -B "$p/oracle.py" | diff - "$p/oracle.log"
python3 -B -m unittest discover -s tests -p test_l1_shared_writer_fields_115.py
~~~

## UniqueKeyState and ValueState writer paths, RE-001 #3914

The earlier vote-frame comparison found two 735-byte header helpers
with three fixed differences each. Rebuilding the batch-31 vote model
with vendored rmp 0.8.14 and a 12-unit consumer matches the two complete
helpers at 0x57ce100 and 0x57ceba0, including the marker comparisons.
The 16-unit Cargo build matches the 713-byte pairs at 0x25e7670 and
0x25e7940, and 0x3d4f6d0 and 0x3d50270. A matching map header selects
one compiler instance where the alternative has a 307-byte helper.
These are separate build contexts. They do not identify an upstream
dependency version uniquely.

Three 630-byte callers still admit three choices each. The 12-unit
build instantiates UniqueKeyState with a unit key and three different
ValueState layouts. At displacement +571 it enters a 1,572-byte
collector. The collector's +945 reference leads to the direct writer.
The +588 reference leads to a pair serializer whose +313 reference
selects the writer used when buffering an unknown-length sequence.
On #115 the collector has a different extent and the equivalent paths
have different offsets. The direct calls and tail jumps in map-paths.tsv
give the following endpoints.

| Caller | Direct | Buffered | Layout model |
| --- | --- | --- | --- |
| 0x536d0f0 | 0x5366d20 | 0x53669c0 | B20, B20 |
| 0x536deb0 | 0x5366180 | 0x5368ac0 | B104, B72 |
| 0x536f000 | 0x53685f0 | 0x53697e0 | B32, NoVoter |

Both endpoint functions match in fixed code and frame for one choice
per row. Crossing choices gives 12 extent failures. The names describe
layout stand-ins. The batch-31 label B32 for the outer value is unsafe
to interpret as a recovered type. Its own driver instantiates the unit
case. The intermediate collectors, key semantics and exact source types
remain open.

The comparison covers 36 writers from RE-008-node115-consensus-identity-batch-31
and four additional copies at 0x36799d0, 0x5366180, 0x5369540 and
0x5369f10. Each copy gets its own reference checks. Across 26,583 bytes,
25,089 agree raw and all 24,943 fixed bytes agree excluding four bytes
per compiler relocation. All 122 previously unrecorded operands match
their compiled literals. Of 288 code references, 125 match in fixed code
and frame including 93 header references. Another 161 have unequal
extents. Both 1,131-byte collectors at 0x22158f0 and 0x22583b0 have
174 fixed differences, listed in map-edges.tsv. No additional window
credit or gate change.

```sh
p=research/work-items/RE-001-i3914-writer-fields-115
d=$(mktemp -d work/maps.XXXXXXXX)
bash "$p/map_build.sh" "$d"
python3 -B "$p/maps.py" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_writer_fields_115.py
```

## QuorumStatus in indented JSON

RE-001 #3914, Linux x86-64 node #115 as above, replayed on 80b715fb001.
The [tag comparison](../RE-008-node115-consensus-tagged-fields/) used opaque
payloads for the aligned and embedded forms. This experiment uses the
[bridge votes](../RE-011-i3917-bridge-plain-serde-json/), the
[small records](../RE-001-node115-list-writers/) and the independently
reconstructed [global action](../RE-001-node115-vote-global-json/).
The [Rust enum](quorum.rs) derives Serialize with Q first and N second.

[All 16 outer functions](quorum.tsv) match outside 346 four-byte relocation
fields. They contain 16,311 bytes, 14,927 fixed. All 61 data fields previously
absent from the inventory's operand comparison agree, including the 32 tags and
29 overflow Locations. All frames agree. Each of the following rows tests the
discriminant at offset zero. The conditional branch at the end of the test
takes the Q path.

| Payload | Copies | Test for N | Payload call displacement |
| --- | ---: | --- | ---: |
| unit | 3 | byte 1 | none |
| digest | 4 | byte 1 | +469 |
| address and USD | 6 | dword 1 | +423 |
| VoteGlobalAction | 3 | dword 134 | +435 |

The six 1,008-byte outer bodies cannot distinguish the two vote types on
their own. Following the call at +423 gives the following pairs.

| Outer | Inner | First field | Second field |
| --- | --- | --- | --- |
| 0x28996c0 | 0x2922440 | destination | usd |
| 0x2899ed0 | 0x2920320 | user | usd |
| 0x3677060 | 0x44d3d10 | user | usd |
| 0x3677450 | 0x44d5f70 | destination | usd |
| 0x5364a00 | 0x5afebd0 | destination | usd |
| 0x5364df0 | 0x5afcc70 | user | usd |

The first four payloads are 707 bytes. The wrong compiled alternative
differs at fixed byte +95, in addition to its different first key. The last
two are 402 bytes, with a separate object closer. They match a different
build. The tests swap all three pairs in both directions. Three 260-byte
hex helpers agree including the prefix operand. The action build with 16
codegen units gives the 1,017-byte outer body and a 7,647-byte child.
The separate eight-unit ThinLTO build gives the 7,646-byte child at
0x28f20d0, its 114 table entries and 128 literal references. It does not
establish the other two action bodies. The existing P12 Pending struct is
a separate user of the action serializer. The new enum drives this comparison.

The [edge log](quorum-edges.tsv) reports 544 outcomes for 540 references,
including both 707-byte candidates. 396 match outside helper relocations,
36 load the memcpy slot, 105 differ in size and four differ in code. Three
references to 0x2eabb50 have four extra trailing CFA bytes in the compiled
398-byte helper. The unlinked library's two external overflow handlers
are resolved by their full symbols in the bridge objects. No claim of a
single linked image, ownership transfer or gate change.

[Offline output](quorum.log) and [extracted records](quorum.json.xz)
reproduced in a second directory. From the repository root run

```sh
p=research/work-items/RE-001-i3914-writer-fields-115
d=$(mktemp -d work/quorum.XXXXXXXX)
bash "$p/quorum_build.sh" "$d"
python3 -B "$p/quorum.py" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_writer_fields_115.py
```

## Tracker policy and state selection, RE-001 #3914

Which writer receives a tracker row in the direct path of MessagePack
sequence collection? The 25 [call chains](rows-paths.tsv) on the same
Linux x86-64 node #115 show eight combinations. Offsets in these tables
are decimal and point at the first displacement byte in each caller.

| Tracker bytes | hsc | Inner writer bytes | Instances |
| ---: | --- | ---: | ---: |
| 583 | empty array | 630 | 3 |
| 585 | empty array | 664 | 2 |
| 585 | empty array | 710 | 2 |
| 597 | empty array | 730 | 3 |
| 600 | empty array | 630 | 4 |
| 624 | q, i | 630 | 3 |
| 636 | q, i | 664 | 6 |
| 645 | q, i | 710 | 2 |

For example, 0x28a7a80 and 0x28a8ea0 have identical fixed code.
Their last displacement at +531 selects 0x2252540 and 0x223d050
respectively. Each collector has a call at displacement +899.
The destinations are 0x28a17a0 and 0x28a1040 respectively. The first
loads the hex encoder through the GOT, the second calls 0x2922950.
The analogous pair at 0x5370490 and 0x5370950 is in reverse order.
These are observations from the direct branches. We do not infer
the identity of the buffered branch or claim whole-collector matches.

[rows.rs](rows.rs) instantiates the batch-31 tracker with seven row
layouts and two policy types. The keys name, hsc and i identify the
outer writers. Empty hsc uses the same array-length helper as the tuple
header. The others reach one of three policy writers. Two are 275 bytes.
The 312-byte writer at 0x420ccf0 calls 0x4199450 for each f64.
The build keeps serialize_f64 out of line in a private copy of
rmp-serde for this group only. Its 59-byte helper differs in extent.
The other two groups have a 417-byte helper. It matches 0x4e380c0
and differs at +296, +300 and +301 from 0x25e85a0.

[rows.py](rows.py) verifies [53 complete functions](rows.tsv) with
32,762 bytes. Raw agreement is 30,497 bytes, fixed agreement 30,274
after excluding each four-byte compiler displacement. Unwind records
and all 191 literals agree. Nineteen functions and 80 literals overlap
maps.tsv, leaving 34 functions with 111 previously unrecorded fields.
Header checks reject 43 alternatives calling a 307-byte helper.
Eight functions still admit two instances. [rows-edges.tsv](rows-edges.tsv)
retains both. The 431 call fields therefore give 489 comparisons, with
234 fixed-code and unwind matches, 248 different extents, and seven
same-length code mismatches. Row and payload stand-ins identify layouts
only. No ownership or gate changes.

Run from the repository root with rustc 1.95.0. [rows_build.sh](rows_build.sh)
uses offline Cargo with locked release builds and vendored rmp 0.8.14.
Two fresh directories produced identical archives and [output](rows.log).
Staging the private dependency outside the temporary Cargo workspace
initially gave two archives. The only differing helper was the 546-byte
write_str of a rejected instance, with 60 versus 64 CFA bytes. Keeping
the copy under the probe makes Cargo use the same crate identifier in
both directories. The comparison retains all unwind bytes.

```sh
d=research/work-items/RE-001-i3914-writer-fields-115
out=$(mktemp -d "$PWD/work/tracker-rows.XXXXXXXX")
bash "$d/rows_build.sh" "$out"
python3 -B "$d/rows.py" "$out"
python3 -B -m unittest tests.test_l1_shared_writer_fields_115
```

## Checkpoint and exchange Context writers

RE-001 #3914, base 73a80c379a0, same Linux x86-64 #115 digest. The four
[owned writers](checkpoint.tsv) account for 54 previously unrecorded data
operands. They cover 3,971 bytes, 3,439 raw equal, all 3,387 outside compiler
fields equal, with equal unwind records. No registration or ownership changes.

[checkpoint.py](checkpoint.py) checks the thirteen keys in emission order,
following the nonce key into the field helper in each build. In the 901-byte
MessagePack body at 0x4d93030 the helper reached at +210 also supplies
hardfork, version and round. The two 1,129-byte bodies contain these keys
directly. Both models match both outer functions, so the verifier uses the
actual calls at +765 and +805 to tell them apart.

* At 0x276a2d0 both target 0x282f170, the 105-byte time field.
* At 0x421d2c0 both target 0x4309920, a 93-byte field referencing Time.
  [An additional dynamic caller](checkpoint_time.rs) keeps the name
  argument visible. The target continues to 0x41a0380, where the 189-byte
  model exceeds the target by 17 bytes.

The exchange JSON body at 0x421d730 loads the nonce at +556. Forwarding
[the nonce by value and the round by reference](checkpoint.rs) reproduces
the caller and all 20 immediate Rust calls, including the 193-byte nonce
field, 142-byte Round entry and its use inside the 661-byte Hardfork writer.
The previous Context model still differs at +556. Both JSON models emit
the same 60 [boundary vectors](vectors.jsonl.xz).

[Field destinations](checkpoint-fields.tsv) and [replay output](checkpoint.log)
cover 52 distinct matching addresses through depth three. Nineteen distinct
callee extents disagree, including the MessagePack primitives and boolean
field, both JSON integer helpers and the JSON time formatter. Terminal
records with dashes in the data column compare fixed code and unwind only.
No behavior of the captured binary was executed.

The MessagePack models use the [ABCI harness](../RE-008-node115-abci-context-rmp/)
and [checkpoint layout](../RE-009-i3923-abci-checkpoint-context/). Rust type
names, including Mac, and source-level boundaries remain hypotheses.
Two clean builds reproduced the compiler records and vector bytes.

```sh
p=research/work-items/RE-001-i3914-writer-fields-115
d=$(mktemp -d "$PWD/work/checkpoint.XXXXXX")
python3 -B "$p/checkpoint_build.py" "$d"
python3 -B "$p/checkpoint.py" "$d" | diff -u "$p/checkpoint.log" -
python3 -B -m unittest tests.test_l1_shared_writer_fields_115
```
