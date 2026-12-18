# RE-005 #3912 · CSignerAction::VoteJail buffered readers

Action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static ELF virtual addresses. No execution of the node, no progress gate.
Source base dd2f2e06a8. Four serde 1.0.229 library instantiations allocated
to action-wire with vendored-crates dependency credit.

## Comparison

The [decoder names](../RE-001-node115-decoder-type-names/functions.tsv)
give two occurrences of the two-element variant expectation. Both were
open in the [action decoder probe](../RE-010-alt-action-deserializers/README.md).
Both now match outside object relocation fields.

| Error family | Complete half-open FDE | Raw equal | Equal outside relocations | FDE / LSDA bytes |
| --- | --- | ---: | ---: | ---: |
| serde_json | 0x2186290..0x2186d46 | 2467 / 2742 | 2438 / 2438 | 84 / 169 |
| rmp_serde | 0x218bdf0..0x218cbd9 | 3222 / 3561 | 3197 / 3197 | 84 / 165 |

Two distinct parent bodies, zero raw-equal, two relocation-qualified,
5,689 / 6,303 bytes equal raw and all 5,635 fixed bytes equal.
[bodies.bin](bodies.bin) holds the parents followed by the two Time adapters.
[comparison.json](comparison.json) preserves their complete relocation
lists, referents and per-build helper comparisons. Each mask covers a
four-byte ELF operand. JSON has 35 PC32, 29 PLT32 and 12 GOTPCREL.
MessagePack has 45, 34 and 12 respectively. Both parents have matching
placed CIE, FDE and LSDA bytes. Only the two caller-bound Time adapters are added as helpers.
No twins or nested date parsers are registered.

## Evidence

The direct calls from 0x2a6cf60 +174 and 0x2a6d0b0 +177 agree with
the [ownership leads](../RE-001-node115-l1-ownership/members.tsv).
Offsets refer to displacement bytes. The callers are outside the lane.
Both readers reference descriptor 0x642ba28 with length 54. Two
references per reader select the ordered signer, jail_until slice at
0x6446430. Both have two field-index bounds excluding 2. The two
15-entry signed jump tables at 0x5e2d58 and 0x5e2f24 resolve to
different sets of in-body offsets, checked entry by entry.

| Field | JSON displacement offsets and target | MessagePack displacement offsets and target |
| --- | --- | --- |
| signer | 1099, 1415 to 0x21224d0 | 1262, 1524 to 0x211f110 |
| jail_until | 981, 1875 to 0x2123e30 | 1129, 1639 to 0x2126100 |

### Following the signer and time fields

The CSigner probe uses the family B CSigner(Address) wrapper in place
of the first probe's User(Address). This reproduces both parent bodies
and both complete relocation lists. The calls still refer to User in
the object. For each destination, resolve the definitions from both
sites and enumerate the symbols at that exact section, value and size.
The User and CSigner instantiations are aliases of the same 237-byte
JSON or 235-byte MessagePack definition. Replacing CSigner by User
removes the CSigner alias. The earlier User probe had the
same bodies without the alias. This identifies the address layout
and explains why the call symbol alone cannot identify the node type.
Both builds reproduce the Address reader reached twice per wrapper,
0x2122e30 (323 bytes) or 0x2125310 (627 bytes), including placed
unwind. No new registration for these four addresses.

The Time adapters are independent called records. Each has three
PLT32 references to a nested reader, four GOTPCREL references to
the deallocator slot 0x64df4a0 and one PLT32 to the resume stub.
The two records add 713 / 771 raw bytes and 707 / 707 fixed bytes.

| Complete Time FDE | Raw | Fixed | FDE / LSDA bytes | Inner calls |
| --- | ---: | ---: | ---: | --- |
| 0x2123e30..0x2123f81 | 308 | 305 | 56 / 25 | +63, +130, +196 to 0x21d2100 |
| 0x2126100..0x21262b2 | 405 | 402 | 56 / 26 | +66, +135, +221 to 0x21d2280 |

All four registered bodies total 6,402 / 7,074 raw and 6,342 / 6,342
fixed bytes. The inner Time calls remain masked. Both node destinations
are 383 bytes. The family B probe has a simplified date parser and
the corresponding functions are 473 and 509 bytes. The object pass
requires those two negative controls. The earlier
[decoder links](../RE-005-action-decoder-links-186c130/) document
distinct out-of-lane date helper calls. These comparisons do not
establish date parsing semantics.

A first 16-unit probe with CSigner directly and without the extra
ValidatorL1VoteAction use produced 4219 bytes for MessagePack, with
four calls to the Address reader and the outer wrapper inlined.
That probe changed more than one variable. It does not isolate a cause.

[vote.py](vote.py) uses the adjacent ModifyAqav2 comparator with the
VoteJail expectation, key set and 24-unit build. That comparator
previously required a specific enum name, label and 16 objects,
preventing this comparison. Its original default checks are retained.
Resolve all 15 JSON and 27 MessagePack in-lane direct call sites from
the actual object definitions. Their seven and ten distinct destinations
match outside relocations, with three shared between modes. The only
frame discrepancy is four trailing object bytes at JSON map end
0x21def40. Its LSDA agrees. The log prints target FDE length and
extra padding separately. This result retains that mismatch.

The object passes also check PC32 strings, locations, jump tables,
formatter extents and vtable layouts. For source locations compare
the crate-relative suffix and line and column. The stored-body replay
checks 53 literal and switch operands, then verifies recorded addresses,
slots, hashes and unwind records. It rejects swapping the two keys,
changing the count from two to three, corrupting the final table entry,
or flipping the first or final fixed byte (+2737 or +3556).
The outer enum, external callee bodies, full vtable graph, transitive
dependencies, final link and runtime behavior remain open. Next compare the nested date visitors using the locked NaiveDateTime
implementation from the trading action decoder.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3 and rustc
1.95.0 (59807616e). [build.sh](build.sh) copies the locked
[family B probe](../RE-002-node115-serde-family-b/harness/)
and adds an internally tagged consumer of CSignerAction. The probe
retains the decimal and extra vote consumers used for ModifyAqav2.
ThinLTO, 24 codegen units, overflow checks, v0 symbols, save-temps,
locked offline dependencies, at most five jobs, final link suppressed.
The two clean post-ThinLTO object passes and stored replay reproduce
[offline.log](offline.log).

~~~sh
p=research/work-items/RE-005-action-vote-jail-218bdf0
for n in a b; do bash "$p/build.sh" "work/vote-jail-$n"; done
{
  python3 -B "$p/vote.py" --objects work/vote-jail-a
  python3 -B "$p/vote.py" --objects work/vote-jail-b
  python3 -B "$p/vote.py"
} >work/vote-jail.log
cmp "$p/offline.log" work/vote-jail.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
~~~

Use --write on the first object pass to regenerate the packet. Then
run vote.py --register and make catalogue to update the action-wire
shard through the existing decoder layout registration routine.
