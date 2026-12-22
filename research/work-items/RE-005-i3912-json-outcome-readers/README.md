# RE-005 #3912 · JSON outcome and oracle readers

Action-wire on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference f1027c6834 plus the vote-register packet, with the same Rust inputs as 2a6a845603. Can the vote
harness also reproduce nested OutcomeDeployOperation and reference oracle
readers? Static comparisons only. No captured code or harness was executed.

## Evidence

The E8 at ELF VA 0x4730936 calls 0x44bd910. This function calls eight
of the following readers. RegisterAndAssociateNamedOutcomeFromTemplate
calls the nested instance reader at 0x3fb02e9 and 0x3fb061a.
RegisterQuestionFromTemplate at 0x3f937b0 calls the other instance
reader at 0x3f93bae and 0x3f93d50.
0x4731e34 calls 0x3fae5e0 which calls the oracle reader at both
0x3fae8a6 and 0x3faeb1d. Each name and arity below comes from the
compiled expectation string and the corresponding relocated target
slice. The first four name struct variants of OutcomeDeployOperation.
All ranges are whole .text FDEs with exclusive ends. offline.log has
the call bytes, body hashes, FDE and LSDA locations, all operand offsets
and the immediate helper comparisons.

| Reader | Entry | End | E8 | Arity | Raw / bytes | Equal outside relocations |
|---|---|---|---|---:|---:|---:|
| ChangeQuestionDescription | 0x3fa8010 | 0x3fa8ac6 | 0x44bde22 | 2 | 2475/2742 | 2462 |
| RegisterAndAssociateNamedOutcomeFromTemplate | 0x3faff10 | 0x3fb0c1d | 0x44bdb12 | 2 | 3055/3341 | 3041 |
| RegisterAndAssociateNamedOutcome | 0x3fb1d70 | 0x3fb2b4a | 0x44bddea | 2 | 3248/3546 | 3234 |
| ChangeOutcomeDescription | 0x3fb45e0 | 0x3fb50a1 | 0x44bdb3d | 2 | 2485/2753 | 2473 |
| RegisterTemplateArgs | 0x40b3d90 | 0x40b5b20 | 0x44bdce9 | 4 | 7066/7568 | 7040 |
| UnvalidatedTemplateInstance | 0x40f74a0 | 0x40f88d9 | 0x44bdb9e | 3 | 4779/5177 | 4761 |
| UnvalidatedNamedOutcomeTemplateInstance | 0x40fa5e0 | 0x40fb42d | 0x3fb02e9 | 2 | 3373/3661 | 3361 |
| UnvalidatedReferenceOracleConfigChange | 0x4108680 | 0x41093f3 | 0x3fae8a6 | 5 | 3141/3443 | 3123 |
| SettleQuestionArgs | 0x41105e0 | 0x4111ac0 | 0x44bdc6d | 3 | 4957/5344 | 4936 |
| SettleOutcomeArgs | 0x411bc80 | 0x411d6bd | 0x44bdc1a | 5 | 6180/6717 | 6149 |

## Implementation and comparison

The independent model in src/node115-alt-trading-action-deserialize
(outcome.rs and vote_global.rs) instantiates the vendored serde_json
StrRead readers. The [vote build](../RE-005-i3912-json-vote-register/)
adds the Register flag default in a scratch copy and retains IO error
users. Two separate builds of this model and harness sharing the locked
dependency build produce identical bodies.bin, comparison.json and
offline.log. No output placement or instruction rewriting. Each of ten
distinct bodies differs in raw form. 40,759 of 44,292 bytes agree raw,
40,580 of 40,580 outside 928 four-byte PC32, PLT32 or GOTPCREL fields
from the ELF objects. Each field is a zero operand with addend -4.
The checker requires a matching operand boundary on both sides. For
legacy pcmpeqb instructions it checks the RIP ModRM and signed trailing
disp32 directly because Capstone 5.0.7 reports size two with prefix 66.
Changing the first fixed byte, omitting the first relocation or supplying
the wrong reader expectation fails on each body. The checker compares
CIE/CFI and LSDA via the action reader packet's unwind comparator.

At the four variant cleanup sites the local OutcomeDeployOperation
destructor symbol is also defined in two other objects. The three
bodies have lengths 789, 1061 and 1189. Resolving STB_LOCAL in the
calling object selects the 789-byte body, which qualifies against
0x3f40e10. Reusing a helper keyed only by mangled name would lose that
distinction. No destructor credit here.

## Relocation predictions from sibling readers

The first placement experiment covers the eight outer readers only. The ninth
reader at 0x40fa5e0 serves as a helper witness. Its expectation slice
at 0x647d600 is used twice. Its body and fields must agree with the
candidate reached from the parent. It contributes one window, with
its own 75 fields excluded in the registry. A separate experiment
below withholds this reader.

withhold.py takes one reader at a time out of the eight. It builds a
destination map from the other seven and requires a unique destination
for any key it uses. The key includes the ELF relocation kind and the
full symbol with instantiation hash, exact literal bytes, or file and
line/column record. All eight definitions must occur in the same
compiled object so a local symbol in another unit cannot supply a
binding. Repeated operands in the withheld reader supply no evidence
for one another.

Both builds reproduced withhold.log. The first pass predicted 605
fields using symbols, literals and locations. Identifying shared
vtables by the actual ELF symbol index in the common object supplies
24 more. Equating vtables by contents would conflate distinct copies.

Four more fields have independent data witnesses in .rodata. One
literal occurs just once. For each of three jump tables the search
requires a unique four-byte-aligned base where every signed word
added to that base reaches the corresponding compiled case offset
from the start of the reader.

Each single-string expectation has eight copies in the relative
relocation index. As a placement hypothesis, take the nearest to
the separately established Register slice at 0x647d838. That selects
the right address for all 24 references. The log lists the alternatives.
This inference depends on locality in this image. The five-string
field list has three copies and remains unplaced.

For the eight reader-specific Expected vtables, follow the compiled
object relocation at +24 to the formatter. Its 25 bytes have one
relocation at +14 to the type name without the arity suffix. Each
formatter matches three full FDEs with that exact literal in the ELF.
Filtering relative relocations by those methods and the full vtable
layout gives five or eight possible tables per reader. The nearest
to the same Register anchor works in all eight cases. Selecting the
second nearest instead fails every time.

In total, 665 of 749 fields are placed. After applying S + A − P
to the unplaced code, all 35,118 bytes outside the remaining 84
fields match. Shifting each predicted destination by one separately
fails the comparison in all 665 cases. The pending list comprises
83 fields without a peer binding and the five-string reference.
The two description readers at 0x3fa8010 and 0x3fb45e0 now agree
on every byte (2,742 and 2,753 respectively) under the above
placement assumptions. The log gives the inferred destinations,
pending offsets and resulting hashes per reader. This is a
retrospective test against the observed layout, including a locality
hypothesis informed by that layout. The registry still measures
the unplaced objects.

## Second pass on the 84 pending fields

[resolve.py](resolve.py) first requires the complete earlier log to
reproduce. It predicts another 84 fields before comparing those words
in the readers. The new search uses the same object as the reader for
its symbol witnesses. It considers functions of at least 80 bytes,
requires a single matching whole FDE across the image after masking
object relocations, and checks any decoded literal, table or slice.
None of the eight readers supplies a new witness. [resolve.log](resolve.log)
lists 25 matching functions with source and target hashes. Five definitions
at 0x3f21c30, 0x3f27740, 0x40fa5e0, 0x4029e30 and 0x3fc91d0 supply 14
destinations directly. These and consistent references from matched
functions account for 42 fields in total.

The following are layout inferences tested against this particular link.
The placement rules were developed with the target available. They are
not evidence for an identical linker invocation.

* The two witnessed outcome destructors lie at 0x3f40a10 and 0x3f44970.
  Restricting four more destructor searches to their aligned 64 KiB
  region reduces 29, 22, 197 and 23 possible matches to one apiece
  (eight fields). Two Result cleanups each have 46 candidates. Checking
  the payload destructor at displacement +60 selects 0x3f219a0 and
  0x3f230f0 respectively (eight fields). The destructor at 0x3f40a10
  also binds the two cursor calls via its own +475 and +519.
* Two role decoders match. Only 0x44be270 calls the matching 2,707-byte
  arm at +306. The other calls a 2,558-byte function. This places two
  calls. For the remaining two Option readers, take the candidate closest
  to the lower of two witnessed Option addresses (four fields). This is
  weak evidence for type identity. In particular, the child at 0x42074b0
  is 672 bytes versus the model's 720 and the error helper at 0x3ef3450
  is 71 versus 207.
* Four fields use the sole relative pointer destination for each four-byte
  string with matching length. For ten fields, require an adjacent object
  constant in the target pool and choose the hit closest to the Register
  expectation text. For the five-entry field list use the closest slice
  to the Register slice. The remaining single letter k is closest to the
  other four independently bound letters at 0x7c246e, two bytes past c.

Together the passes place 749/749 words. Each of the 84 new placements
fails under an individual low-bit change with no remaining mask. All eight
readers agree on all 35,454 bytes after conditional placement. No placed bytes enter the
registry, and no additional helper or twin credit is requested.

### Two map calls in RegisterTemplateArgs

The fields at +1255 and +5166 both refer to one map symbol. The parent
and both visitors are excluded from descendant credit. Search 1,801-byte
FDEs for E8 fields +242 and +563 reaching 499-byte sequence and 789-byte
map visitors. Require their respective +142 and +139/+285 fields to reach
full matches of the compiled 943-byte next_element_seed, 265-byte
next_key_seed and 777-byte HintKind reader. The sizes and sites are from
the observed map family. Both of these paths pass.

| Map | Sequence | Map visitor | Element seed | Key seed | HintKind |
|---|---|---|---|---|---|
| 0x3c8fa20 | 0x3771e30 | 0x374dff0 | 0x3f63af0 | 0x3f485a0 | 0x448f7d0 |
| 0x3ca4440 | 0x3773c20 | 0x372e4f0 | 0x3f6fb90 | 0x3f47c30 | 0x448f7d0 |

The two instantiations of visit_map for keyword-to-hint and
keyword-to-value both refer to the same undefined global next_key_seed
in codegen unit 15. The PLT32 relocations at +139 and +161 share symbol
index 391. Test whether the target preserves this sharing. Start with
the independently matched 0x40fa5e0. Its fields +927 and +1639 point to
0x3c939b0, which calls 0x375c670 at +563. At +161 that visitor calls
0x3f485a0. Only the first chain above uses this same key reader.
This selects 0x3c8fa20 without consulting either RegisterTemplateArgs
operand. Substituting 0x3ca4440 separately at either site fails.

All three visitor comparisons agree outside relocations through the key
call. The first fixed differences occur at +177 in the 670-byte visitor
and +153 in both 789-byte visitors. The map model remains 133 bytes short
of the 1,801-byte target. The sharing hypothesis resolves two operand choices
without establishing the map or visitor bodies.

## Withholding the nested reader

[nested.py](nested.py) starts over using the original eight readers
as witnesses for the ninth. It never feeds its placements back into
the outer experiment. Of 75 fields at 0x40fa5e0, 61 have unique peer
destinations. The same adjacent-literal and locality rules supply two
keywordToValue references, two slices and one formatter table. The
parent's cleanup at 0x3f44970 calls the two container destructors at
+53 and +62. Both also occur in the nested reader. For the four Result
cleanup calls, 46 candidates narrow to 0x3f28420 after checking the
payload and IO error calls. The keyword-to-value cleanup has 151
candidates. Seven call both container destructors. Only 0x3f41900 is
in the same aligned 64 KiB region as 0x3f44970.

For the remaining two fields at +927 and +1639, test the call layout
of the two map readers above. Search all FDEs long enough to contain
the four calls. Two have E8 displacement +825 bound to the same
tree destructor 0x3931430 and calls at +242, +563 and +799. Only
0x3c939b0 calls the other container destructor 0x458e610 at +799.
It also reaches visitors of 614 and 670 bytes, exactly the two
lengths from the object. The alternative 0x3caf8e0 calls 0x45913c0
and its map visitor has 718 bytes. These are graph and size constraints
only. The model of 0x3c939b0 still differs in extent.

[nested.log](nested.log) records 75 predicted fields and 3,661/3,661
equal bytes after placement. Each individual low-bit change fails.
### UnvalidatedTemplateInstance at 0x40f74a0

A final pass in nested.py holds out this tenth reader. The other nine
supply 92 fields, including two calls to 0x3c939b0. Three references to
deployerFeeScale use the unique occurrence at 0x450850. The three slice
references and one formatter reference use the same proximity rule as
before. The 205-byte payload destructor has 31 candidates. Ten call the
two expected container destructors at +45 and +56. Only 0x3f42020 lies
in the same aligned 64 KiB region as 0x3f44970. Of 46 possible Result
destructors only 0x3f24ca0 calls that payload at +60 and the expected
IO error helper at +69. The latter destructor supplies four fields.
All 5,177 bytes agree after placement. All 104 low-bit changes fail.

Across the three experiments, 928 of 928 fields were placed.
The references between parent and child make this a set of conditional
comparisons. They do not establish independent whole-program placement.

## Typed map comparisons for the two outstanding keyword readers

Reference 9c91714319. This separate build checks the hint map called
from 0x40b3d90 and the value map called from 0x40fa5e0 and 0x40f74a0.
The first build's extent misses above remain in comparison.json.
[maps.sh](maps.sh) instantiates the action crate's L1Map with
UnvalidatedKeyword keys and either HintKind or UnvalidatedString values.
It exposes Rows in a scratch copy, inlines deserialize into named entry
points and retains additional users of Vec push and from_unique_rows
in the library. The second visitor user comes from
[the map harness](../RE-002-node115-elf-json-small-map/).
The duplicate scan follows [the bulk constructor](../RE-001-node115-alt-l1map-bulk/).
No change to the shared action crate.

| Value | Reader | Sequence visitor | Pair seed | Object visitor | Constructor |
|---|---|---|---|---|---|
| HintKind | 0x3c8fa20 | 0x3771e30 | 0x3f63af0 | 0x374dff0 | 0x3cc3040 |
| UnvalidatedString | 0x3c939b0 | 0x376e4b0 | 0x3f4da10 | 0x375c670 | 0x3cbb6f0 |

[maps.py](maps.py) follows the compiled symbols at displacement fields
+242 and +563 in each reader. The two visitors for each value type
call one common constructor. At +139 and +161 the object visitors call
one key seed 0x3f485a0. The string value seed at +206 is 0x3f4be20.
The hint pair seed at +491 and object visitor at +285 both call the
777-byte HintKind reader 0x448f7d0, which also matches outside relocations.

The original action reader expected only “a map”. The vtables at
0x6466100 and 0x6465fe0 point to 0x36cce90, whose +14 relocation
selects 29 bytes at 0x79dccb, “a map or a sequence of tuples”.
Both pair seeds use 0x38db600, “a tuple of size 2”. The scratch model
uses the longer map text. The key and value types are supported by these
edges and the outer readers. A layout-compatible type can still emit
the same bytes.

[maps.log](maps.log) records twelve distinct whole FDEs including both
seeds of the object reader. Across two builds sharing locked dependencies,
8,576/9,492 bytes agree raw with the target and 8,504/8,504 agree outside
247 zero disp32 or rel32 fields (PC32, PLT32 or GOTPCREL, addend -4).
No full raw match. Both builds give the same log with source and target
hashes. The checker compares CIE, CFI and LSDA, including absence,
and rejects a fixed-byte flip and removal of a relocation per body.
Each operand line gives offset, ELF kind and destination. For calls
through a GOT slot the next column gives the resolved pointer or import.
The checks include jump table entries, panic locations, vtables and literals.

Three controls separate the code generation effects.

* Only the original map harness's io::Error users retain 891 and 915
  bytes for the two pair seeds instead of 943 and 962.
* Only the vote harness's io::Error users retain 1,668 and 1,686
  bytes for the readers instead of 1,801 and 1,803. Keeping both sets
  gives simultaneous matches for the readers and seeds.
* With both sets, switching array_windows() back to windows(2) yields
  457 and 475 bytes for the constructors instead of 455 and 473.

Of 51 further direct or GOT-resolved FDE destinations, 45 have a
qualifying object body. The log separates source candidates by calling
object when possible and records candidate lengths, digests and results.
The four misses are 0x3d09c10 (170 vs 206), 0x3ef1a90 (207 vs 102),
0x3ef3450 (207 vs 71) and 0x5c56b60 (1,484 vs 619). The allocator
targets 0x6355830 and 0x635de30 lack object definitions. Import execution,
unwind placement and recursive closure of the callees remain open.
These support comparisons add no registry entries or gate credit.

### Two IO error destructors

The root readers' +354 and the pair seeds' +703 and +747 resolve to
different object symbols for the same Repr drop. The root definition
is 170 bytes. The seeds' definition is 206 and qualifies against
0x3f38b20. To test whether it also accounts for 0x3d09c10, take all
five destinations from 0x3f38b20. Four GOT references use 0x64df4a0,
and the final unwind call uses 0x63f0a50. Applying S − 4 − P with
the respective field addresses reproduces both complete 206-byte
targets, which have different raw hashes. CIE, CFI and LSDA agree
at each address. Flipping one bit per displacement fails all ten
checks. This gives a matching alternative for 0x3d09c10 while
retaining the original root call mismatch.

For the other three misses maps.py also checks the previously linked
bodies byte for byte in the RE-002 error-copy and reserve packets.
These comparisons across builds do not prove a single linked caller
graph. Neither the destructor copies nor these separate matches add
to the twelve-body totals.

## Results and limitations

54 of 60 immediate helper destinations qualify outside their own object
relocations. The unplaced candidates and all six negatives remain in
comparison.json. The error constructor 0x3ef1a90 is 207 vs 102 bytes,
parse_str 0x5c56b60 is 1069 vs 619, the map reader 0x3c8fa20 is 1668
vs 1801, the nested instance map at 0x3c939b0 is 1686 vs 1803
and the Option reader 0x4516c50 is 335 vs 354. The 938-byte
B-tree cursor 0x3904070 agrees on only 137 fixed bytes. RegisterTemplateArgs
calls that cursor at displacement fields +2841 and +2941 and the map
reader at +1255 and +5166. Next isolate the call to 0x3904070
when the tree traversal advances the cursor.

Literal and table operands, source locations, expected-value vtable
bytes and formatter destinations are checked. GOT checks use known
slots and pointer values. Import resolution, allocator and panic bodies,
transitive helper calls and data, full unwind placement and whole-ELF
identity remain open. The ten comparisons are vendored dependencies
allocated to action-wire. No first-party credit or gate change.

## Reproduce

Run from the repository root on Linux x86-64 with assertions enabled,
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and rustc 1.95.0.
Use fresh output directories. The referenced scripts pin the lockfile,
offline paths, opt-level 3, overflow checks, ThinLTO and 16 codegen units.
Use --write with the first --build to regenerate the archives.

```sh
p=research/work-items/RE-005-i3912-json-outcome-readers
v=research/work-items/RE-005-i3912-json-vote-register
bash "$v/deps.sh" work/base145
for d in work/set145a work/set145b; do
    mkdir "$d"
    bash "$v/build.sh" "$d/candidate" work/base145 candidate
    python3 -B "$p/check.py" --build "$d/candidate" >"$d.outcome"
    cmp "$p/offline.log" "$d.outcome"
    python3 -B "$p/withhold.py" "$d/candidate" >"$d.hold"
    cmp "$p/withhold.log" "$d.hold"
    python3 -B "$p/resolve.py" "$d/candidate" >"$d.resolve"
    cmp "$p/resolve.log" "$d.resolve"
    python3 -B "$p/nested.py" "$d/candidate" >"$d.nested"
    cmp "$p/nested.log" "$d.nested"
done
for mode in keep io windows both; do
    bash "$p/maps.sh" "work/map-$mode" work/base145 "$mode"
done
bash "$p/maps.sh" work/map-second work/base145 both
for build in work/map-both work/map-second; do
    python3 -B "$p/maps.py" "$build" work/map-windows work/map-keep work/map-io >"$build.log"
    cmp "$p/maps.log" "$build.log"
done
python3 -B "$p/check.py" >work/outcome145.log
cmp "$p/offline.log" work/outcome145.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py" --register
python3 -B tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```
