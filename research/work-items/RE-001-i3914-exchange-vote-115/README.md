# Exchange vote insertion at 0x28b02b0 (#3914)

The #115 FDE ends at 0x28b1aa9 (6,137 bytes). The Rust function is
6,201 bytes. This is an extent mismatch with no caller byte credit.
The node and object have 30 and 29 LSDA site records respectively.

## Reproduce

From the repository root with the pinned node materialized and the test
dependencies installed, run this file's sibling `python3 verify.py` by path.
Add `--rebuild` on x86_64 Linux with Rust 1.95.0 to repeat two clean
ordered builds, one action control and one inlining control. Cargo is offline. The verifier reads
the capture and object files as data and never runs the resulting programs.

The Rust inputs are the sibling global-vote-add-5378220 harness and
node115-alt-vote-ordering action definitions. See build.py for the exact
substitutions. Return the entire winner by value, put the key before the
digest in the inner call, project rows before counting and combine the two
filters. Inline count and the saturating sum. The control keeps the original
action definitions. Both produce identical **unrelocated caller bytes**.

| Helper | Node and ordered bytes | Original types |
| --- | ---: | ---: |
| Clone 0x2936420 | 4647 | 4675 |
| PartialEq 0x2937a80 | 2691 | 2685 |
| Ord 0x1d68ec0 | 3504 | 3512 |

Of 23 non-PLT direct helpers, 19 including these three agree over the entire
extent outside the object's four-byte PC32, PLT32 and GOTPCREL fields.
The verifier checks zero placeholders and reports differences over the
common prefix separately from length. This does not establish relocation
targets, jump tables, unwind equivalence or runtime semantics.

In records.json each call row gives node offset and form, object offset
and form, node destination (slot for indirect calls), and object symbol.
Pairing by instruction order gives 65 calls and 32 distinct destinations
with consistent repeated pairs. The memcpy slot is sometimes loaded into
r12 or r15. The original comparison tracks register writes in linear
order. The cleanup comparison below checks reaching definitions and
the contents of the four PC32 data references.

The roster and quorum implementation is a stand-in. Among the mismatches
are the digest insert at 0x2dc4330 (1,002 vs 996) and two iterator jumps. No gate changes or dependency promotions are proposed.

The map combines the row access helper from RE-001-node115-alt-l1map-insert
with the vacant insertion from RE-001-node115-foundation-l1map-insert-inlined.
Removing the inline hint on iterator next follows the round-insert probe.
Together these changes reproduce the address insert (0x2dc6e60, 998 bytes)
and set collector (0x23495e0, 834 bytes) in the tracker build. Both have
prior evidence. Neither counts as a new window.

## Search comparator

Following RE-010-i3919-exchange-vote-search, pass the query first but
compare the stored key against it. The wrapper is kept out of line for
proposal lookups. This keeps the tree ordering and the two other signer
maps unchanged. The caller uses 0x24c7fa0 twice. Entry at 0x2dbb700
calls the same search at +0x2d. Both Rust searches produce identical
objects for the function body and its five comparator relocations.
All five node calls lead to 0x24a8b30. The ordered comparator matches
3,696 bytes outside 40 fields. The original types produce 3,722 bytes,
despite matching the surrounding search. This nested comparator is
separate from the 23 direct helpers. No relocation placement is claimed.

## Quorum boundary

The 561-byte body at 0x28a9b70 agrees outside ten fields. Its two
rules use different call forms. The first calls 0x36c7f70 directly.
The second calls through slot 0x64e0160, which points to 0x14cf1d0.
The local predicate is adapted from RE-008-node115-vote-quorum-variants
and kept externally visible to preserve the argument list. Projecting
each side through a generic key_set follows the round insertion probe.
The predicates are build stand-ins only. In particular the assertion
and count threshold in sets_has_quorum are not recovered voting rules.

## Optional validator action cleanup

The unmodified inlining policy gives 759 bytes for the outer drop at
0x29329b0. Keeping the validator drop out of line with the Rust 1.95.0
LLVM force-attribute option produces the missing tag test at +0x212.
The node compares the word at +8 to 0x8000000000000014 and skips the
drop on equality. The tail jump at +0x231 reaches 0x2933720.

The outer 779 bytes and inner 82 bytes agree outside 32 and three
relocation fields respectively. The verifier checks that the caller,
unwind sites and other 22 direct helpers are unchanged. The control
first obtains the crate identifier from the compiled outer drop symbol.
This is a controlled compiler experiment. It does not establish the
original build flags, jump table contents or a new coverage window.

## Map defaults

The default path borrows the occupied slot with get_mut and expect, as in
the original harness. A vacant slot initializes its value once and returns
the occupied entry from either the ring or tree insertion. The separate
map insert operation retains the indexed access used for the address set.

This reproduces the 415-byte support default at 0x2421da0 outside seven
fields, consistent with RE-001-i3906-a-vote-support. The verifier checks
both memcpy calls, the ring and tree destinations, and the expect_failed
slot. It does not claim new coverage for the already registered helper.
The outer default at 0x2422a40 is 298 bytes against 294 and still differs.

## Replacement cleanup and source locations

RE-001 #3914, l1-shared. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b18. Static analysis. No additional window or gate credit.

The call at +0x1583 drops the previous result at RSP+0x230 after
saving its replacement at RSP+0x660. The node's exception table routes
this call to +0x1774, then +0x17c5, where a test of R13 against 0x86
can skip the drop at +0x17d6. In the compiled caller the corresponding
landing pad goes straight to that drop.

[cleanup.py](cleanup.py) follows all predecessors from +0x1583 back to
+0x14ea, including landing pads as possible entries. This path requires
the fallthrough of the equality branch at +0x14f1. RBX cannot be 0x86.
The node stores RBX at RSP+0x660 and copies it into R13 at +0x1578.
Under the x86-64 SysV callee-save and unwind conventions, R13 keeps
that value on entry to +0x1774. The test cannot skip the drop here.
This deduction applies only to this incoming edge.

Of the 65 static calls, 64 have matching cleanup call sequences before
this deduction. Call 48 agrees after it. Each sequence records the LSDA
action and call ordinals, following both arms of each conditional jump
until resume or panic. [cleanup.json](cleanup.json) preserves both
sequences. The normalized CIE, personality and types agree. The range,
CFA program and LSDA differ. Full cleanup state and callee behavior
remain open.

The [reaching-definition walk](../RE-001-i3914-l1-indirect-115/) checks
the register calls on both sides. The node calls memcpy eight times via
the load at +0x12af. The probe uses two loads for five calls and three
direct GOT calls. Register rows give target call and load offsets, probe
call and load offsets, then the slot. For a direct GOT call the call
itself reads the slot. All 66 compiler fields are checked at instruction
boundaries, including four PC32 references.

[metadata.json](metadata.json) holds the ordered object's frame and three
compiled Location records. The records match path, length, line and column.
The node contains 27 matching accum.rs records, eight map.rs records and
five filter.rs records. Both adjacent digest trackers select the same
four addresses in the same order as this caller. This corroborates the
observed addresses. The records alone leave multiple possible placements.

From the repository root, run the commands in [cleanup.log](cleanup.log).
Omit --rebuild to replay saved data. The controls perturb all 66 field
offsets separately, both memcpy loads, a repeated call destination, the
source locations, the replacement tag checks, the register transfer and
an exception-table landing pad.

## Four typed helpers under alternate build settings

The paired iterator and library builds in [typed.py](typed.py) use the
ordered harness and the build choices from [round insertion](../RE-001-i3914-round-insert-115/).
The inputs use VoteGlobalAction, Digest and Address throughout. The verifier
checks the direct caller edges and compares the symbols with the ordered
build, allowing different base and probe crate disambiguators for the library.

| #115 start | Operation | FDE bytes | Equal outside fields |
| --- | --- | ---: | ---: |
| 0x238eed0 | Action to votes iterator | 554 | 538/538 |
| 0x238f770 | Unit key to record iterator | 548 | 532/532 |
| 0x2422a40 | Outer entry default | 294 | 270/270 |
| 0x2dc4330 | Digest insertion | 996 | 952/952 |

Four codegen units reproduce both iterators. Both panic edges in each
iterator name navigate.rs at 534:47 and 161:36 and call unwrap_failed.
For the default, [entry.rs](entry.rs) retains an extra consumer of vacant
insertion in a single-unit library object built with PIE and LTO off.
The tree and deque calls reach 0x26dd5f0 and 0x24bcc30. The bounds
message, memcpy and expect_failed roles agree. The panic location
**differs** at this site. Rust has base/src/lib.rs 211:63 and the node
has entry.rs 64:17.

For digest insertion the [identifier set model](../RE-001-node115-l1map-identifier-inserts/)
keeps the occupied results of the deque and tree branches in separate
options. The probe applies that construction to the ordered tracker's
actual Digest and unit value. The occupied path uses insert, the vacant
path gets a mutable reference from insert_entry, and the deque access
uses indexing. Leaving in the inline(always) attribute produced 1,109
bytes. Removing it gave the measured 996. The caller symbol agrees
without removing any crate disambiguator.

At +0x19d the call field leads to 0x23b5550, distinct from the identifier
model's target 0x388cc70. The bounds message agrees, but Rust reports
base/src/lib.rs 203:49 instead of entry.rs 64:17. Three of the six
non-PLT direct callees of digest insertion agree outside their fields.
The remaining three differ in length.

| Callee | Probe bytes | Node bytes |
| --- | ---: | ---: |
| 0x244be40 | 958 | 938 |
| 0x23b5550 | 402 | 403 |
| 0x24c06d0 | 253 | 254 |

[typed.json](typed.json) retains all four complete bodies, 25 four-byte
fields, referenced data and normalized unwind records. Ranges, CIEs,
personality, CFA, LSDA, types and call sites agree. The main build
remains at 19/23 direct helpers. Across separate builds all 23 have
matching code outside compiler fields. This does not establish a
single build, equivalence of the caller, or identity of the nested
callees. No additional window or gate credit. Rebuild and mutation
test commands are in [typed.log](typed.log).

## Ownership evidence for the two deque comparisons

The [inventory](../RE-001-node115-l1-shared-binary-inventory/on-hold.tsv)
held 0x24a8b30 and 0x57d5580 under R7. Their only direct callers were
library searches, and neither comparison names a type. The following
evidence supports **action-wire, R1, probable** for both under the
[ownership rules](../RE-001-node115-ownership-rules/rules.md). This is a
proposed revision to the inventory. The old observations, registrations
and gate decisions are unchanged.

[order.py](order.py) reads the 0x36b0549 call and its four string arguments,
including VoteGlobalAction. The [pretty writer](../RE-005-i3912-vote-global-pretty-dispatch/)
at 0x46bd4e0 selects a slot by subtracting 20 from the first word and
using rank 77 on underflow. The [serializer](../../../src/node115-alt-trading-action-serialize/src/vote_global.rs)
and [typed ordering](../RE-001-node115-alt-vote-ordering/src/action.rs)
declare the same 114 variants in the same order. The writer's table agrees
with the prior writer evidence for all 114 labels. Labels come from the
source model, including cases that pass the payload to a separate writer.

The complete FDEs of both comparators match the ordered search probe
outside 40 fields each. The independent 3,504-byte Ord method at
0x1d68ec0 matches the same build's method outside its own 40 fields.
Each uses the writer's rank calculation. The deque comparisons load
RSI first, reversing the method's RDI-first order. Their [switches](../RE-001-agent-vote-57d5580/)
and the standalone method's table each have 113 entries. Rank 113
(`ttt`) takes the branch above 112 and returns the cleared AL.
The other three unit variants `t`, `P` and `FF` also return without
accessing a payload. No out-of-domain input behavior is inferred.

[order.tsv](order.tsv) gives the four dispatch destinations per rank.
For each equal-rank arm, follow both successors of conditional branches,
count each instruction once, and stop at returns, traps and external tail
jumps. Group by the sorted lists of compiler transfer symbols and
non-stack, non-RIP memory operand (displacement, width) pairs, excluding
LEA and NOP. All 114 rows agree across the three comparisons. There
are 49 groups, 34 used by only one variant. The whole variant set,
operand shapes and comparator types support the proposal. The groups
alone do not identify a variant. Neither the sequence of memory accesses
nor the full semantics of nested methods have been proved.

[order.log](order.log) records the replay and negative controls. Changing
one word in each of the four tables separately or changing a comparison
symbol breaks the check.

## Exchange caller with the reconstructed tracker

RE-001 #3914, l1-shared. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8da7e389f2c. The 6,201 versus 6,137 byte difference above remains.

[selector.py](selector.py) checks the earlier call, location and cleanup
reports before binding the 66 compiler fields of the ordered Rust build to
measured destinations. The probe occupies a separate interpreter range
at 0x10000000. The two runs differ only in where the direct call at
0x2699767 goes. One enters 0x28b02b0 and the other enters the probe.
Both use the [exchange trace](../RE-010-node115-exchange-global-vote/)
from 0x2bf00f0 with the same helper boundaries. The interpreter reads
instructions as data. No node or linked probe executable runs.

* The 2,963 submissions in 1,711 sequences reproduce the published input
  and output digests. The result, application, candidate and support
  projections agree. The ordered list of tracker call sites also agrees
  at each submission, including all 33,682 visits in this set.
* Eight large-tree inputs compare both signer roles at the limit. Existing
  keys bypass counting. With one foreign candidate among 2,200, another
  candidate is still admitted for a voter supporting the other 2,199.
  A probe mutation to the immediate at +0x1065 blocks the 2,200th.
* The [JSON action reader](../RE-001-i3914-tracker-modes-115/) supplies
  the active words of ten settings, five per action. These runs also
  interpret the node's clone and drop at 0x2936420 and 0x29329b0. The
  target keeps distinct entries for m(0) and m(u64::MAX) under each
  action. Each of the ten wins once per combination of chain 0 or 3 and
  order of the final two voters. A duplicate first voter leaves support
  unchanged. Inverting the post-insertion quorum branch at probe +0x1275
  incorrectly selects on the first submission.
* In 120 separate trials the harness supplies an already decided row.
  The comparison at +0x480 of the node rejects a competing key without
  changing support. The same key receives the new support. Even when
  its entry was deliberately omitted, the tracker creates it. The test
  at +0x11d2 suppresses both quorum calls in these cases. These fixtures
  test internal state, including inconsistent rows. They do not show
  that a live exchange leaves a decided row in place.

[settings.txt](settings.txt) records the 520 normal steps. Columns give
chain, step within the round, voter (1 and 2 validator keys, 3 listed),
action index, dispatched index or -1, and ten digits. Each digit combines
support bits 1, 2 and 4 for those voters. Indices 0–4 are kkk, 5–9 mmm,
each in order e, n, t, m(0), m(u64::MAX). The integrated Rust exchange
[test](../../../src/exchange/tests/l1_tracker_settings_115.rs) compares
each step and checks that the round has been removed before dispatch.

The [offline log](selector.log) counts 77,286 visits to 39 of 65 sites per
side, excluding setup for the pre-decided trials and the controls. The
call digest covers the original stream and the eight limit cases. The
settings digest covers the additional rounds and decisions. No conclusion
about unvisited branches, panic handling, independent linkage or helper
identity follows. Allocation, epoch weights, selected clones, drops,
collections and the action handler retain the exchange probe's models.

Run from the repository root with pinned inputs and offline dependencies.

```sh
python3 -B research/work-items/RE-001-i3914-exchange-vote-115/selector.py
python3 -B -m unittest discover -s tests -p test_l1_shared_global_vote_28b02b0_115.py
CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --locked --offline \
  --manifest-path src/exchange/Cargo.toml --target-dir work/selector-test -j3 \
  --test global_vote --test l1_tracker_settings_115
```
