# RE-010 #3920 · Which B-tree operations rebuild with the cap callers?

Component dex-registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Based on the [cap comparison](../RE-010-dex-cap-apply/README.md)
at 3e51a92f2f, including the alternative MIT L1Map. No new registrations,
ownership changes or gate request. All coordinates are ELF VAs with
exclusive ends. The node and visor were never executed.

## Result

Two separate builds reproduce both sides of the cap mutation, including
the complete B-tree deletion path down to rebalancing and the vacant
entry insertion path down to recursive node splitting. This tests which
callees the compiler actually selects in the same build as the cap
caller. The Rust allocation shard already covers shared helpers.

| CGUs | Root | Matched FDEs | Equal raw | Equal outside RELA |
|---|---|---:|---:|---:|
| 16 | 0x2c44900 | 17 | 11,957 / 12,694 | 11,938 / 11,938 |
| 6 | 0x55a6f90 | 17 | 11,987 / 12,697 | 11,941 / 11,941 |

These include the two callers, four map operations and two raw-equal
289-byte searches already tested by joint.py. Each search has two object
definitions and one destination. The other 26 complete FDE comparisons
span 19,612 bytes with 18,414 equal raw. Every difference falls in an
object relocation. The two configurations are separate hypotheses.
Neither is asserted to be the original build.

| Callee in order of descent | Lower copy | Upper copy |
|---|---|---|
| L1Map remove | 0x2dcd2b0 | 0x4ddda90 |
| OccupiedEntry remove_kv or BTreeMap remove respectively | 0x26dfa40 | 0x51d6f00 |
| remove_kv_tracking | 0x1d5eef0 | 0x4d35630 |
| remove_leaf_kv | 0x1d47d30 | 0x4d1a510 |
| merge_tracking_child_edge | 0x1ccce70 | 0x4c9ee30 |
| bulk_steal_left | 0x1cbe910 | 0x4c92e20 |
| bulk_steal_right | 0x1cc46f0 | 0x4c9b700 |
| L1Map insert | 0x2dc3ef0 | 0x4dd5560 |
| VacantEntry insert_entry | 0x26db1d0 | 0x51f31e0 |
| insert_recursing | 0x1c73210 | 0x4c39ea0 |

The lower removal calls occupied-entry removal at displacement field
+197 decimal. The upper calls tree removal at +36. Both inserts use
+942 for vacant entry insertion. [Trace](tree.json) retains every
object symbol, target extent, raw difference offset, input and body
digest and outgoing edge of each qualifying body, including wrap_copy,
map drop, collection into Vec and its reserve/grow helpers. A field
triple is offset in bytes, ELF type, observed destination. Each group
uses 47 PC32, 43 PLT32 and 99 GOTPCREL four-byte fields with addend -4.
Addresses are decoded from the node and checked on replay. They are
conditional assignments, not independent linker predictions.

## Data and unwind

The source and node agree on 14 literal payloads and 21 compiler
Locations per group beyond the caller data checks. The verifier reads
the absolute object path relocation including its symbol offset, then
checks the path against the dynamic RELATIVE addend. One original
Location per group failed at 0x642faf0 or 0x649cc08. The probe originally
reported l1_map.rs line 188 column 27. Both targets resolve to 0x4402cd,
base/src/l1_map/entry.rs line 64 column 17. Constraining the existing
row_value helper to that path and coordinate with include! in a temporary
copy reproduces both Locations. The unconstrained control keeps every
measured text body, unwind record and other constant unchanged.
The coordinate is an explicit constraint. Original file contents remain
unknown.

All 16 GOT references by name agree across groups. memcpy and memmove
resolve by GLOB_DAT symbol. The other 14 slots have RELATIVE addends
at FDE starts. Their implementations and the caller's Debug vtable
method remain unproven. The verifier checks CIE bytes after personality
placement, CFI, PC and LSDA edges and ten full object LSDA payloads.
The raw frame triples contain object FDE, target FDE and object LSDA
or null. The object has four extra trailing zero bytes at 0x2dcd2b0
(88 vs 84) and 0x5ba66c0 (80 vs 76). All other frames in these two groups have equal lengths.

## Limits and controls

The walk starts at the compiled apply symbol and follows direct function
relocations to unique whole-section STT_FUNC definitions. It stops at
the unwind PLT edge, indirect calls and the first failed comparison on
each branch. The borrowed iterator uses a checked five-byte trampoline.
Its target function is compared separately. The second search symbol
must reproduce the same raw body before aliasing is accepted.

Six failures per group remain, eleven distinct target addresses.
The [log](tree.log) lists object and target lengths, raw equal bytes
(overlap only for differing lengths) and relocation count for matches.
Borrowed next (0x2391270 / 0x513c740) is 516 vs 548. Update dying_next
(0x2447830 / 0x51da3a0) is 958 vs 938. Scalar dying_next (0x24465c0 /
0x51db960) has the correct 938-byte size but only 145 equal raw bytes.
The projected error drop at 0x44e0810 is 356 vs 842. The BTreeMap
collector at 0x23a3e50 / 0x5158390 is 396 or 746 vs 397. VecDeque
insert_mut at 0x24b9e30 / 0x57ee100 is 270 vs 271. No failed body
contributes to the table. Below we test the one-byte deque discrepancy
with a library build. Integrated linking, other registry
operations and the full ownership denominator remain open.

The verifier rejects a flipped first byte on every match and omission
of the first relocation wherever present. Flipping each field's low bit
passes masking and changes its destination. Exact trace replay checks
these destinations. Only full object and target extents qualify.

## Reproduce

From the repository root, on Linux x86-64 with Python 3, pyelftools 0.33,
capstone and rustc 1.95.0, use the locked sweep dependency build.
The parent census runs only independent Rust tests. The tree comparison
runs rustc with edition 2024, opt-level 3, overflow checks, ThinLTO,
save-temps and emit=obj. It repeats the constrained build twice per
configuration and runs an unconstrained control. No target code runs.

```sh
export CARGO_BUILD_JOBS=5
p=research/work-items/RE-010-dex-cap-tree
q=research/work-items/RE-010-dex-cap-apply
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-dex-registry-pdi-sweep/probe/Cargo.toml
python3 -uB "$q/census.py" work/dex-sweep-target
python3 -uB "$q/joint.py" work/dex-sweep-target
python3 -uB "$p/tree.py" work/dex-sweep-target >work/tree-replay.log
cmp "$p/tree.log" work/tree-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

## Library control for the promotion path

The 270-byte deque insertion above uses a five-byte direct grow call.
The target has a six-byte indirect call at +0x2d. The lower collector
likewise calls the sort directly. Following the [foundation promotion
experiment](../RE-001-node115-foundation-map-promotion/README.md),
the verifier also compiles the constrained cap source as an rlib
with 16 CGUs and embedded bitcode. It makes the anchor main public,
then links a three-CGU ThinLTO driver calling it. Both use rustc 1.95.0,
edition 2024, opt-level 3, overflow checks and save-temps. Only the
post-LTO library objects are inspected. The driver never runs.
Two fresh builds agree. Each is compared against both insert subtrees.
The apply body is now 696 bytes and fails the 834-byte extent check.
The library comparison therefore starts at insert, with no combined
caller claim.

The insert, search, reserve, growth, wrap, entry and recursive split
bodies shared with the first builds retain their source hashes. Both
insertions call a matching 271-byte deque operation at +587 and a
matching 397-byte tree constructor at +476 (decimal field offsets).
The GOTPCREL assignments resolve grow via 0x64e5c48 to 0x57fca80 and
driftsort_main via 0x64e52f8 to 0x4f40c30. These are dynamic RELATIVE
edges to FDE starts. Both destination bodies qualify in this build.

| Additional comparison | Lower | Upper |
|---|---|---|
| insert_mut | 0x24b9e30 | 0x57ee100 |
| BTreeMap from_iter | 0x23a3e50 | 0x5158390 |
| bulk_push | 0x1d0f560 | 0x4cc8d10 |
| insertion_sort_shift_left (raw) | 0x26c6b90 | 0x53e5a10 |
| Vec from_iter | 0x2344480 fails, 406 vs 561 | 0x5b7a1a0 |

The library walk follows GOT references when the exact function
symbol exists in the same library build. Both paths share five more
complete FDEs. From driftsort_main the direct call to 0x4f5ed00
reproduces drift sort. Its four calls through 0x64eb590 lead to
0x4e8b7d0, where the compiled quicksort is 1,614 bytes vs 1,598.
From grow the slot at 0x64e66d8 resolves to grow_one at 0x43bbbf0,
which calls finish_grow at 0x43bd550.

**Link conflict.** The same object symbol for finish_grow already
serves the reserve branch at 0x231dc90 or 0x5963650. The second
definition needed at 0x43bd550 has the same source hash and all four
references agree, but one definition cannot occupy both destinations.
The walk permits only this explicit split. It establishes reuse of a
compiled body and leaves the duplicate definition unresolved.

The library groups qualify 18 and 19 FDEs. Excluding the 18 comparisons
that repeat the main builds and counting the five shared FDEs once
leaves 14 additional target bodies, 7,338 of 7,700 bytes raw and
7,316 of 7,316 outside 96 fields. At 0x5b7a1a0 the object frame has
four extra trailing zero bytes (84 vs 80). The same occurs at
0x4f40c30 and 0x4f5ed00 (80 vs 76). Scalar dying_next still fails
in both copies. Across the first two experiments 48 distinct target intervals
qualify, including four raw matches. This adds no registry credit.
The same replay command checks these controls. Next test whether
the [two-unit collector layout](../RE-001-node115-alloc-unit-split/README.md)
for 0x2344480 can coexist with the insert subtree.

## Caller with both update iterators

[Iterator replay](iter.py) uses the same temporary source and rustc flags
as the direct map builds with three codegen units. The method expression
updates.iter().into_iter() then gives the correct 834-byte length but
seven unmasked differences at offsets 55, 59, 65, 70, 159, 192 and 236
(decimal). The [log](iter.log) records offset, source byte and target
byte. Disassembly shows rsi and rdi exchanged in the initialization of
the borrowed iterator. Expanding just the match in L1Map::iter at the
call site, retaining into_iter(), gives the original matching caller
hash and both iterator bodies together on two builds.

| Caller field | Lower | Upper | Equal raw per copy | Outside RELA |
|---|---|---|---:|---:|
| +0x176 via step tail jump | 0x2391270 | 0x513c740 | 532/548 | 532/532 |
| +0x2c7 direct dying_next | 0x2447830 | 0x51da3a0 | 906/938 | 906/906 |

[Records](iter.json) follow the real object symbols and check all four
navigate.rs Locations per group. The Location addresses differ across
copies but all resolve to 0x43a956. Borrowed next has a 40-byte FDE and
16-byte LSDA, dying_next an 80-byte FDE and 20-byte LSDA. There is no
padding discrepancy. The step adapter remains a five-byte jump in
the object. The caller's target displacement points directly at the
iterator. No original link-time elimination is inferred.

This configuration loses the direct map matches. It produces a
1,089-byte remove and a 2,060-byte insert, and the 171-byte map
drop differs. Together the experiments qualify 52 distinct FDEs,
34,158/36,063 bytes raw and 34,071/34,071 outside 498 fields. Four
raw matches and 48 relocation-qualified matches include already
registered helper windows. There is no increase in coverage and no
claim that one build reproduces all of them. At this stage five target
addresses still fail across builds (0x2344480, 0x24465c0, 0x51db960,
0x44e0810, 0x4e8b7d0). The complete registry denominator remains open.

After the tree comparison, replay from the same working directory.

```sh
p=research/work-items/RE-010-dex-cap-tree
python3 -uB "$p/iter.py" work/dex-sweep-target >work/iter-replay.log
cmp "$p/iter.log" work/iter-replay.log
```

## Distinguishing the two consuming iterators

The same tree.py replay includes two more builds per configuration.
In the first configuration the cap binary uses seven CGUs and also
takes the addresses of L1Map::<u64, u64>::get and get_mut. These
anchors affect code generation. Their use in the node is unknown.
The expression for the borrowed iterator remains unchanged.

| Root | Matched FDEs | Equal raw | Equal outside RELA |
|---|---:|---:|---:|
| 0x2c44900 | 11 | 7,973 / 8,429 | 7,965 / 7,965 |
| 0x55a6f90 | 19 | 14,167 / 14,950 | 14,122 / 14,122 |

For both roots the same build now matches the caller, borrowed next,
update dying_next, insert and scalar dying_next. The upper group also
matches remove and its rebalancing subtree. Lower remove is 613 vs 750.
Both groups fail at the 356-byte error drop, 396-byte tree constructor,
270-byte deque insertion and 171-byte map drop. The last has the right
length but different code.

The scalar symbol is reached directly from insert at +327 and +711
and from the 641-byte collector at +295, +375, +485, +535 and +615.
The upper remove also reaches it at +455 (all field offsets decimal).
At 0x24465c0 and 0x51db960 each body has 906/938 equal raw and 906/906
outside eight fields. Using that symbol against the 938-byte update
iterator instead leaves 260 unmasked differences in each group.
The two navigate.rs Locations resolve to lines 600 and 198, columns
48 and 39. The four deallocation references use slot 0x64df4a0 and
both unwrap failures use 0x64df830. The scalar frames have four extra
trailing zero bytes (84 vs 80), with equal 20-byte LSDAs.

## Following promotion through the recursive sort

With nine library CGUs and the same three-CGU ThinLTO driver,
both insert subtrees retain every previously matching body and edge.
The 696-byte outer caller and scalar iterator still fail. The lower
deque collector still measures 406 vs 561. The four indirect calls
from drift sort now reach a matching quicksort through 0x64eb590.

| Target | Operation | Equal raw | Fields |
|---|---|---:|---:|
| 0x4e8b7d0 | quicksort | 1,556 / 1,598 | 11 |
| 0x540a190 | small_sort_general_with_scratch | 1,162 / 1,181 | 5 |
| 0x53e15e0 | sort8_stable | 881 / 885 | 1 |
| 0x4e63ca0 | median3_rec | 167 / 167 | 0 |

Quicksort uses the same slot recursively at +864 and calls drift
sort at +1512. Its +58 and +183 fields reach the small sort and pivot.
The small sort reaches sort8_stable at +90 and +120. Both small sorts
reference 0x64dfb58, resolving to 0x1686060. The four frames have
equal lengths and matching CFI. Only the scratch sort has an LSDA,
20 equal bytes. The literal at 0x91885c is `mid > len`. Both compiler
Locations point to quicksort.rs at 0x440d59, line 77 column 31 and
line 71 column 23. The allocation and panic destinations remain
conditional assignments.

Across all configurations [tree.json](tree.json) and [iter.json](iter.json)
now identify **58 distinct qualifying FDEs**, five raw and 53 qualified
only, 39,736/41,770 equal raw and 39,646/39,646 outside 531 fields.
The four sort bodies are shared between insertion paths. These counts
exclude duplicate occurrences and failed probes. Two addresses remain
unmatched across the walks, 0x2344480 and 0x44e0810. Separate existing
witnesses for those addresses do not prove that the corresponding
caller uses a matching symbol in this build. No claim of a single
integrated build or of additional first-party windows follows.

## Joining the cap error cleanup and formatting paths

RE-010 #3920, same node and digest as above. Starting from the joint
caller in 1a5805501b, can one compilation reproduce its two destructor
calls and both methods in the panic vtable? [error.py](error.py) builds
the same cap and map source with the MIT [error layout model](../RE-005-node115-error-drop-glue/)
and the locked local dependencies of [error-drop-copies](../RE-010-node115-error-drop-copies/).
It names tag 342 UnknownPdi, uses repr(u16), and widens the inert first
variant to six u128s for the 112-byte size and 16-byte alignment. Tag
names are hypotheses. [format.rs](format.rs) models the two literals
from [resume-debug](../RE-010-node115-exchange-halt/resume-debug/).
It returns a formatting error for all other tags. No behavior claim
extends to those tags.

The original ok_or expression now produces 844 bytes. Its error
branch loads and stores a pointer at rsp+0x78 around the tag write.
The target at 0x2c44be5 writes 0x156 at rsp+0x70 and proceeds directly
to the literal address. [lookup.rs](lookup.rs) spells out the successful
lookup, binding and dropping the unused error before returning the
house. Failure constructs the same tag and unwraps Err. The source
path and 17:33 coordinate remain explicit constraints. Giving the
allocator its own module and linking with ThinLTO yields the following
[results](error.log). The driver is never run.

| VA | Function | Equal raw | Four-byte fields |
|---|---|---:|---:|
| 0x2c44900 | apply, lower | 777/834 | 15 |
| 0x55a6f90 | apply, upper | 782/834 | 15 |
| 0x44e0810 | shared error drop | 788/842 | 16 |
| 0x44e1180 | std::io::Error drop | 186/206 | 5 |
| 0x44e41b0 | nested T drop | 210/226 | 4 |
| 0x46ef6d0 | Debug | 46/58 | 3 |
| 0x46dd810 | Display for a reference | 5/9 | 1 |

One compiled caller is compared against two separate destination
assignments. Both +0x1c2 and +0x31c fields refer to the very same drop
definition as the object vtable. In the node the first and last slots
at 0x648c5f8 have RELATIVE addends 0x44e0810 and 0x46ef6d0. The two
nested drops are reached three times and twice respectively. Four
PC32 references from the destructor select tables at 0x7cfc80,
0x7cfef0, 0x7cffe8 and 0x7cff58. The verifier resolves each of the
225 cells from its own RELA to the object text, then subtracts its
individual table base from the placed case VA. Shifting the comparison
by one cell fails. Debug references the same two-byte template at
0x43b857 and calls via 0x64df6f0. The reference adapter jumps through
0x64e28a0 to 0x46ef710. The bounded Display model is 70 bytes versus
14,879 there and remains unmatched. The underlying writer and allocator
are also outside this comparison.

[Raw records](error.json) give the full object bytes, target SHA-256,
field offsets, kinds, addends, conditional destinations, table words
and frame records. All seven STT_FUNC sizes equal the full FDE extents.
All 2,773 bytes outside 59 fields match, 2,794/3,009 raw and 3,009/3,009
after conditional placement. Flipping an opcode or omitting a field
fails. Redirecting each field passes masking and fails its destination
check. CIE, CFI and LSDAs agree with four trailing zero bytes of extra
object frame padding for 0x44e1180. There are no new registrations.
Across the experiments five additional distinct destinations bring the
total to 63 (five raw and 58 qualified only), 40,971/43,111 raw and
40,871/40,871 outside 560 fields. This union does not describe a single
build. The earlier lower Vec collector at 0x2344480 remains unresolved.

Reproduce with the tools above from repository root. Use a dedicated
directory immediately below work for relative Cargo patches. Both the
support rlib (edition 2021) and the caps driver (edition 2024) use
rustc 1.95.0, optimization level 3 and overflow checks. The driver
uses 16 CGUs, ThinLTO and save-temps. Two builds must agree.

```sh
p=research/work-items/RE-010-dex-cap-tree
python3 -uB "$p/error.py" work/dex-cap-error >work/dex-cap-error.log
cmp "$p/error.log" work/dex-cap-error.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Which collector does the lower constructor call?

RE-010 #3920, same #115 ELF and SHA-256 as above. [collect.rs](collect.rs)
isolates the deque to tree conversion at the promotion branch of the
alternative L1Map insert. The full nine-unit library above calls
0x23a3e50 from 0x2dc3ef0 and reproduces the constructor but gives
a 406-byte Vec collector. The new five-unit library reproduces the
constructor with **the same object bytes and all nine target edges**.
Its PLT32 field at +42 now directly names the 561-byte
SpecFromIterNested definition in the same link. There is also a
five-byte SpecFromIter wrapper. The +42 call skips it.

| ELF VA range | Operation | Equal raw | Equal outside RELA |
|---|---|---:|---:|
| 0x23a3e50..0x23a3fdd | BTreeMap from_iter | 362/397 | 361/361 |
| 0x2344480..0x23446b1 | Vec from deque iterator | 541/561 | 541/541 |
| 0x26c6b90..0x26c6c06 | insertion sort | 118/118 | 118/118 |

[Raw comparison](collect.json) includes complete object code, field
kinds, symbols, offset lists, FDEs and target hashes. The collector's
GOTPCREL fields at +59, +85, +480 and +549 select 0x64df498,
0x64df480 and twice 0x64df4a0. Their RELATIVE addends are 0x141e264,
0x6355830 and 0x635de30. The +557 PLT32 field reaches 0x63f0a50.
The associated CIE, CFI and 16-byte LSDA agree. Only the constructor
has four extra bytes of zero frame padding. There are 14 fields across
the three comparisons. As in tree.py, the destination assignments
are conditional on the target displacements. Opcode changes and
omitting a field fail byte qualification. Redirects preserve that
qualification but fail the destination check.

The lower collector was already measured in the
[allocation packet](../RE-001-node115-alloc-unit-split/README.md).
This tests the direct edge with scalar u64 keys and values. It does
not establish the original type names, module sizes or number of CGUs.
Across this packet's configurations the union now has 64 distinct
qualifying FDEs, five raw and 59 qualified only, 41,512/43,672 raw
and 41,412/41,412 outside 565 fields. No new window or gate credit.
The constructor's other branches to bulk push (0x1d0f560, 2072 vs
1632) and drift sort (0x4f40c30, 295 vs 276) fail in this link.
They match in the nine-unit library. No one link covers all paths.

[collect.py](collect.py) reuses the MIT reserve users and module-size
macro from RE-001-node115-alloc-unit-split with 14 integer functions
in the caller module. These are compile-time layout controls. With
four units the from_iter sizes are 375 and 406. With eight the same
397-byte constructor instead calls a 556-byte collector. The program
uses the same rustc 1.95.0, edition 2024, allocator, optimization,
overflow checks and three-unit ThinLTO driver as tree.py. Run after
the earlier tree replay from repository root. Nothing linked is run.

~~~sh
p=research/work-items/RE-010-dex-cap-tree
python3 -uB "$p/collect.py" work/dex-sweep-target >work/collect-replay.log
cmp "$p/collect.log" work/collect-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Can one enum reproduce both Display and cleanup?

RE-010 #3920 on the same node #115 ELF. Starting at the two cap callers,
[display.py](display.py) follows the panic vtable to Debug and its
reference adapter. The object relocation in that adapter names the
same Display definition whose counterpart is the RELATIVE addend of
slot 0x64e28a0. The original seven error-path comparisons above still
hold byte for byte. Their exact Rust symbols change in this link.

This combines the [418-arm generator and verifier](../RE-010-i3912-error-display-match/)
with the [destructor payloads](../RE-005-node115-error-drop-glue/candidate/src/tags.rs).
The result uses Rust layout with 112-byte size and 16-byte alignment,
both asserted at compile time. Order uses the destructor's S type,
the aligned Eth wrapper holds a u64 and Inner, and unused payloads
remain live for drop. The one static message at tag 342 prints
"Invalid perp DEX". [payload.rs](payload.rs) intentionally uses type
labels as stand-ins for three nested formatters. The probe supplies
no rendered-message evidence for their payloads or the full type.
The 12,540 static cases belong to the earlier target decoder.

At **0x46ef710..0x46f312f** the linked probe's saved object has
12,499/14,879 equal raw and 12,495/12,495 equal outside 503 PC32
and 93 GOTPCREL four-byte fields. [display.json](display.json)
preserves the field list, bindings and frame comparison. The verifier
also checks the full object against [the previous raw bytes](../RE-010-i3912-error-display-match/rebuilt.hex).
The 2,536-byte FDEs have equal CFI, with no LSDA. All 418 table
relocations place at 0x7d8c1c. The 26 distinct formatter bindings,
data references, and writer calls reproduce all 14,879 bytes under
conditional placement. Shifting each binding or mutating any table
entry fails. No formatter callee identity follows from its binding.

The inlinable Vault wrapper merges two formatter loads in the arm at
+0x2223 and shortens the object to 14,872 bytes. Keeping Vault separate
restores the full length. Even with equal text, ThinLTO can coalesce
usize with u64 and Scale with f64. Separate non-inlined scalar formatters
preserve the two pairs of target addresses. The debug template also
moves inside pooled rodata, so the verifier reads the ELF symbol offset
and checks both bytes at the selected location.

[Two builds](display.log) compare eight FDEs from one link, 15,293/17,888
raw, 15,268/15,268 outside 655 fields. The earlier Display witness remains
action-wire evidence. Across configurations the packet now measures
65 distinct addresses, five raw and 60 relocation-qualified only,
54,011/58,551 raw and 53,907/53,907 outside 1,161 fields. These
include shared helpers, existing windows and the two distinct callers.
No additional credit or gate change. Reproduce after error.py with the
same pinned toolchain, local dependencies, flags and working directory.

~~~sh
p=research/work-items/RE-010-dex-cap-tree
python3 -uB "$p/display.py" work/dex-cap-error >work/dex-cap-display.log
cmp "$p/display.log" work/dex-cap-display.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Order, Outcome and timestamp via the cap panic vtable

RE-010 #3920, same Linux x86-64 node #115 and toolchain, based on
89048ac022. The [previous Display comparison](display.json) used a
placeholder for Order. [order.rs](order.rs) replaces it with a 32-byte
Rust enum. Its messages and payload interpretations follow the MIT
[action-wire decoder](../RE-005-node115-action-error-arguments/README.md).
[order.py](order.py) includes that enum in the same 112-byte error type
and repeats the cap, cleanup, Debug and 418-arm Display checks. It follows
the compiled Display references instead of searching for text with similar
bytes. The original body at 0x46ef710 contains three references to the
Order adapter. At 0x41c6920 the adapter dereferences its argument and
jumps through slot 0x64e80f0, whose RELATIVE addend is 0x41c9b70.

| Whole ELF VA range | Inferred role | Equal raw | Equal outside RELA |
|---|---|---:|---:|
| 0x3d526f0..0x3d5273b | Timestamp reference | 67/75 | 67/67 |
| 0x41c6910..0x41c6919 | Outcome reference | 5/9 | 5/5 |
| 0x41cad80..0x41cae8d | Outcome Display | 225/269 | 225/225 |
| 0x41c6920..0x41c6929 | Order reference | 5/9 | 5/5 |
| 0x41c9b70..0x41c9f5b | Order Display | 855/1003 | 851/851 |
| 0x44dbe80..0x44dbeb6 | Numeric reference | 44/54 | 42/42 |
| 0x44dbf70..0x44dbf87 | String reference | 20/23 | 19/19 |
| 0x46dd7f0..0x46dd803 | String slice reference | 15/19 | 15/15 |
| 0x46dd820..0x46dd8ae | Byte reference | 130/142 | 130/130 |

For the timestamp at tag 160 the previous placeholder produced a
six-byte adapter. Substituting chrono 0.4.38 NaiveDateTime in the
same enum gives 75 bytes. The +15 GOTPCREL selects 0x64e1158,
whose RELATIVE addend is 0x1628bc0 (NaiveDate Debug). On success
the method at writer vtable +32 receives a space. A second success
advances the record pointer by four bytes and tail-calls NaiveTime
Debug through +71, slot 0x64e1160 with addend 0x162a760. Either
failure returns the error bit. The temporal unit and original type
name cannot be inferred from the code match alone.

For Outcome the earlier u8 wrapper produced a 56-byte adapter. An
exhaustive ten-variant enum generated from the same nested literals
brings it down to nine bytes. Its GOTPCREL at +5 uses 0x64ea678.
The RELATIVE addend selects 0x41cad80, which reads a byte and uses a
PC32 field at +6 for the ten-entry table at 0x7c6450. All entries and
all ten messages compare, including pooled literals with nonzero object
symbol offsets. This model covers only valid discriminants.

For Order the signed first word selects index 2 when nonnegative. Otherwise XOR
clears bit 63 for the index. PC32 at +35 selects table 0x7c63cc. All
27 object entries resolve to distinct in-body targets and reproduce
the signed table offsets. Index 2 stores the String first in memory.
Declaring Price before String produces the observed pointer setup at
0x41c9ca5. Index 6 at 0x41c9e3b reads +8 and +16. Binding the two
references together before formatting matches the instruction order.
Direct bindings have the same 1,003-byte extent but seven unmasked
differences at +720 through +726. The extra binding is a codegen
hypothesis. Original field names, declarations and local bindings
remain unknown.

The numeric wrapper formats its inner f64 through a two-byte template.
The same compiled adapter is referenced by the parent and by three
Order fields. The Order path checks 23 static messages, four templates
and the constant 0.01 at 0x458e48. Both uses of the decimal-pair table
at 0x46ea12 resolve by the imported symbol to a saved ThinLTO object
containing all 200 bytes. The [records](order.json) include input
digests, the digest of the eight parent comparisons, nine complete
unplaced bodies, field assignments, data, table and unwind bytes.
All nine have matching CIE and CFI without LSDA. With chrono linked,
the object FDE at 0x41cad80 has four extra zero padding bytes (24
versus 20). The other eight FDE lengths agree.
The six remaining GOT targets (write, float Display, pad, pad_integral
and the date and time methods)
are checked as RELATIVE addends at FDE starts. Their implementations
are outside the comparison. Eth still uses a stand-in.

[Two builds](order.log) agree. The verifier rejects an opcode change,
missing field, redirection of each masked operand and each table-entry
mutation. Placement uses observed node destinations. Together with
the eight earlier comparisons this link measures 17 FDEs, 16,659/19,491
raw and 16,627/16,627 outside 716 four-byte fields. Across configurations
the union is 74 distinct addresses, five raw and 69 qualified only,
55,377/60,154 raw and 55,266/55,266 outside 1,222 fields. These include
shared and previously measured functions. No ownership, registration,
behavior or gate change follows. Next compare the chrono callees
from this link, including their own outgoing calls and constants.

Run after the display replay using the same dependency cache and flags.
The extra rlib comes from the locked dex-registry time-gate probe,
release profile, ThinLTO, 16 CGUs and overflow checks. Its manifest
and lockfile digests are in the log. Cargo uses the default registry
cache for the time-gate dependencies and the existing isolated cache
for the error probe. Both builds run offline after fetch.

~~~sh
p=research/work-items/RE-010-dex-cap-tree
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-dex-registry-time-gate/probe/Cargo.toml
python3 -uB "$p/order.py" work/dex-cap-error >work/dex-cap-order.log
cmp "$p/order.log" work/dex-cap-order.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Binding the cap panic diagnostic to its argument formatters

RE-010 #3920, based on 4c91781945. Same Linux x86-64 #115 digest
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [argument replay](args.py) starts at both cap assignments above and
repeats all eight error-path and nine nested comparisons. It follows
the actual compiler symbols of the 418-arm Display at 0x46ef710.
Of its 26 distinct formatting destinations, all 23 PC32 and all
three GOT destinations now have matching complete bodies in one build.
The writer is separate. These are shared dependencies of the DEX panic
path. They receive no new ownership, registration or gate credit.

| New comparisons in this link | FDE starts in ELF VA order within group |
|---|---|
| Two address wrappers and intermediate formatter | 0x150d0c0, 0x4228d20, 0x4228da0 |
| H160 Debug, LowerHex and their reference helpers | 0x5bb77d0, 0x5bb78a0, 0x5bb7fe0, 0x5bb92e0 |
| Market and leverage arguments plus local formatters | 0x41d5360, 0x4228d60, 0x4228de0, 0x4304280 |
| Lend, cancellation and USD | 0x41c68e0, 0x41c6930, 0x41c8ab0, 0x44e5c20 |
| Bridge event reference and Display | 0x44dbec0, 0x44e5f40 |
| Numeric and pause arguments | 0x44dbf30, 0x46dd5e0, 0x46dd620, 0x46dd780, 0x46dd7b0 |
| Position and asset Debug path | 0x38db4d0, 0x3c4cda0, 0x46dcde0 |
| Core writer and numeric Display | 0x1680500, 0x1688740, 0x1688a20, 0x1688c00, 0x1689420 |
| Vec Debug, byte Debug and Eth reference | 0x3d81950, 0x46dca60, 0x44dbf20 |
| Debug builders and padding adapter | 0x167d950, 0x167e150, 0x1686b70, 0x1686bd0, 0x168aa10 |
| String and number padding, scalar count, prefix | 0x167fa70, 0x167e9d0, 0x1681020, 0x1686260 |
| Chrono date and time | 0x1628bc0, 0x162a760 |
| Grisu, Dragon and rounding | 0x1682ee0, 0x16832f0, 0x1683960, 0x16848f0, 0x1686300 |
| Panic and bounds dispatch | 0x1680cbf, 0x1680e60, 0x1680e80, 0x16817e0, 0x1681d60 |
| Power and product operations | 0x167dae0, 0x167de30, 0x1685bd0 |
| Assertion and formatters | 0x167bbeb, 0x1680d35, 0x1687260, 0x16873d0, 0x1687590, 0x1688780 |
| Decimal formatting and parts | 0x167bc20, 0x167c040, 0x1680eb0, 0x167eed0, 0x167f130 |

[Records](args.json) retain complete object text, target hashes, exclusive
FDE ends, CFI, field positions, symbol assignments, literal bytes and the
digest of the parent comparisons. [Two builds](args.log) agree. The 68
additional FDEs yield 29,135/30,977 equal raw bytes and 29,069/29,069
outside 477 four-byte RELAs. The writer at 0x1680500..0x16806c0,
prefix helper at 0x1686260..0x16862b4 and Debug adapter at
0x1687260..0x1687270 are raw equal. The other 65 qualify only with
placement. All 77 nested CIE and CFI checks pass, with no LSDAs.
Two object frames have four extra zero bytes at the end,
0x3d526f0 (56 vs 52) and 0x44dbf70 (24 vs 20). Including the eight
cap and error comparisons gives 85 FDEs with 45,794/50,468 equal raw
bytes and 45,696/45,696 outside 1,193 fields. Across configurations
the packet covers 142 distinct VAs, eight raw and 134 qualified only,
84,512/91,131 raw and 84,335/84,335 outside 1,699 fields. These totals
include twins and shared dependencies. They count each address once.

The two 54-byte address adapters differ at +15. Slot 0x64e0ae0 reaches
0x150d0c0 and then slot 0x64e0b78. The second uses 0x64e0b78 directly.
Both reach the same H160 Debug at 0x5bb78a0. Its local reference at +19
leads to 0x5bb77d0, then through 0x64ec1a8 to 0x5bb7fe0. The byte
formatter uses the hex alphabet and prefix at 0x455d40 and 0x4790cd.
All three imported data symbols including the decimal pairs resolve
against definitions saved by ThinLTO. This uses primitive-types 0.12.2
from the [small locked probe](../RE-002-node115-primitive-types-link/probe/).

The [lend probe](../RE-008-node115-lend-error-display/harness/) supplies
the MIT enum implementations, excluding its driver. One non-inlined
USD formatter now serves both the top-level error and the minimum
supply arm at +198 in 0x41c8ab0. Both use 0x64e5a68. A separate Amount
wrapper initially produced 52 bytes and bound two different symbols
to this one target. The replay now requires the same definition.
All 12 table entries at 0x7c639c and six at 0x7d0160 resolve inside
their respective measured FDEs. Bridge events use Formatter::pad.
The [newtype arguments](args.rs) use the String and NonZeroU32
hypothesis of [the thunk probe](../RE-010-node115-action-wire-display-thunks/).
This gives no guarantee about invalid zero inputs. The Pause control
uses write_str for each arm and gives 58 bytes versus 47 with write!.
It also repeats the unpaired Order control. All matched bodies reject
an opcode change. For bodies with relocations we omit the first field
and separately redirect each field as in the Order replay.

At tag 33, formatting the second argument via derived Debug on
Cross or Isolated with a named asset field yields 217 bytes at
0x3c4cda0. See the [PositionIndex model](../RE-007-node115-stream-e2-debug-byte-matches/).
The +74 relocation leads to the 32-byte vtable at 0x64788c0. Its
method at +24 is the exact compiler symbol used directly by tags
34, 37 and 101, with RELATIVE addend 0x38db4d0. Modeling the asset
as Perp(usize) reproduces all 296 bytes after placement. Both the
normal and alternate Debug branches call the 421-byte integer
formatter 0x46dcde0 via fields +113 and +226. The +206 field resolves
a saved core definition of the 48-byte PadAdapter vtable. Its layout
matches 0x64078f8 with three method edges to 0x1686bd0, 0x1686b70
and 0x168aa10. All three methods match outside their RELAs. The write_fmt
method references the same table and calls 0x1680500. The Display negative gives only 54 bytes for
Perp and 95 for Position. These inferred names and types describe
code generation, without establishing source declarations.

### Direct argument and helper checks

Setting 16 codegen units on the support rlib as well as the final
ThinLTO build keeps DebugList::entry out of line. The unpaired control
uses the default support units and produces 514 bytes for Vec instead
of 203. A separate sweep of the paired source with 1 and 2 support units
also gave 514. Limiting ThinLTO imports to 60 instructions in the
earlier single-unit probe produced 180. These are code generation
hypotheses. See also the [storage vector comparison](../RE-009-node115-checkpoint-scan-errors/integrated-vectors/).

Tags 134 and 135 select 0x3d81950..0x3d81a1b. The two bracket operands
are at +42 and +173. The +78 reference resolves to 0x64821e0 and
its only method at +24 selects 0x46dca60..0x46dcb90. Decimal and both
hexadecimal paths check all five data references and both calls to
pad_integral. The +93 operand of the vector loads slot 0x64dfa40 for
0x167e150. This method and DebugStruct::field both use the same
0x64078f8 PadAdapter table as Perp. The character and string methods
reference the same four spaces at 0x45a128. String and integer padding
use different alignment tables at 0x46d78c and 0x46d76c. Both reach
0x1681020 through slot 0x64e1ee0. The comparison checks each 16-byte
mask at its symbol offset within the 208-byte constant section.

For tag 352 the constant Eth stand-in drops the argument load,
giving six bytes. Accessing the nested enum for the string and
dynamic error arms in [args.rs](args.rs) gives the nine-byte
0x44dbf20..0x44dbf29 adapter. Its GOTPCREL at +5 selects 0x64e2288,
whose RELATIVE addend is 0x5bd7df0. Only the adapter qualifies.
The projection returns a formatting error for unmodeled variants.
See [the action-wire evidence](../RE-005-node115-action-eth-display/).

The chrono methods use the two slots already checked by the timestamp
adapter. The date checks all 733 bytes at 0x46bfcb. The local vendor
path initially produced a different panic Location length. The argument
build explicitly remaps the locked vendor root to the prefix observed
in #115 at 0x434576 via --remap-path-prefix. This reproduces all
67 path bytes, line 264 and column 27 at 0x6405468. It establishes
a compatible spelling only. Time reuses unsigned Display and the
same writer. Both chrono methods are already covered by the
[date-time work](../RE-012-date-time-display-115/).

Both float Display paths select the exact and shortest decimal
helpers. Their five-way tables at 0x46d690 and 0x46d6a4 and the
four-way parts table at 0x46d77c are checked cell by cell. The
three alignment tables each share one branch between two cells.
The verifier also checks the four core panic locations against the
compiler source path and binds both references to the 64 ASCII zeros
at 0x46e94d. Every one of the 77 saved helpers must be reachable by
following the parent references, methods and calls in this build.

The four Grisu and Dragon bodies cover 11,460 bytes. Their shared
inputs include 1,296 bytes of cached powers at 0x478770, used by
both Grisu paths through 0x64e1f48, and 40 bytes of powers at
0x478d94 used by both exact paths. The two calls from exact Grisu
at offsets 667 and 871 use the same 417-byte rounding helper.
Across the argument build, 46 distinct panic location records
resolve to source paths with matching lengths, lines and columns.
Six memcpy and eight memset references are checked against
GLOB_DAT relocations at 0x64df508 and 0x64df750, including symbol
names and addends. Dynamic symbol versions, loader bindings and
the libc implementations remain outside this comparison.
See also the [quantity text comparisons](../RE-010-node115-quantity-text-bignum/).

Run after the Order prerequisites above, with rustc 1.95.0 and the
same flags. Only Cargo fetch needs networking. The driver is never run.

~~~sh
p=research/work-items/RE-010-dex-cap-tree
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-primitive-types-link/probe/Cargo.toml
python3 -Bu "$p/args.py" work/dex-cap-error >work/dex-cap-args.log
cmp "$p/args.log" work/dex-cap-args.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

### Power and assertion paths in the same link

The twelve added comparisons at d0e7d4024f as base account for
3,273/3,521 raw bytes and 3,265/3,265 outside 64 four-byte RELAs.
They connect the shared Rust code to the two DEX cap callers in this
build. See also the [Dragon](../RE-002-node115-dragon-powers-source/),
[shift](../RE-002-node115-big32-shift-source/) and
[assertion](../RE-002-node115-std-assert-link/) comparisons.

Dragon exact uses 0x64e1f50 at +419 and shortest at +642 and +684
(all field offsets decimal). Both reach 0x1685bd0..0x1686057.
Its +495 field and seven direct Dragon fields use 0x64e1eb8 for
0x167de30..0x167e026. All five digit products use 0x64e1eb0 for
0x167dae0..0x167de24. The verifier compares the five power arrays
of 8, 12, 20, 40 and 76 bytes starting at 0x478dbc through 0x478e58
exclusive. All three arithmetic bodies reference Location 0x64078e0.

Grisu shortest at +1399 reaches 0x167bbeb through 0x64e1e68.
The shim's +34 reference selects vtable 0x6407720. Its size and
alignment are both eight and its +24 method resolves to 0x16873d0.
The +49 GOT field selects 0x1680d35 through 0x64e1810. The inner
formatter's three PC32 cells at 0x479368 refer to 0x46e9e1, 0x46e9e3
and 0x46e9e5, with independent lengths 2, 2 and 7 at 0x479378.
The initial eq/ne hypothesis failed. Both object and ELF hold
`==`, `!=` and `matches`. Rotating the three labels fails every
comparison. The Debug adapter at 0x1687260 still dispatches through
a runtime vtable. The raw match cannot identify all such receivers.

Of 77 reachable bodies, two distinct internal GOT destinations
remain outside the comparison. They are Eth Display at 0x5bd7df0
and rust_begin_unwind at 0x5c826c0 through 0x64e1f30 from +40
in panic_fmt. The verifier checks the exact remaining set. Next
test a complete Eth enum against the two tables in the action-wire
packet. The concrete writer, original link layout, full registry
denominator and identity gate remain open.

## Do admission and cap writes admit the same House layout?

RE-010 #3920, base 213ef5a9a2. Same #115 ELF and SHA-256 as above.
[shared.py](shared.py) compiles a library containing both apply and
the [approval guard](../RE-010-dex-approval-guard/) against the exact
support rlib from each fresh args build. The Rust assertions enforce a
0x510 stride, approval entries at +0x408, boxed schema at +0x4a0 and
the L1Map at schema +0x30. The former approval probe used a short
error enum. This one uses all 418 variants including E288, E413
and UnknownPdi. The representation of the intervening bytes and
the Cell field remain hypotheses. Two builds agree.

| Target | One CGU | Three CGUs |
|---|---:|---:|
| Guard 0x4527670..0x4527821 | 394/433 raw, 393/393 outside RELA | 460 bytes |
| Deque search 0x455ada0..0x455afe1 | 557/577 raw, 557/557 outside RELA | 557/577 raw via find wrapper |
| Tree search 0x35bea90..0x35beb83 | 242 bytes | 239/243 raw, 239/239 outside RELA |
| Error drop 0x44e0810..0x44e0b5a | 768 bytes | 768 bytes |
| Apply, both 834-byte targets | 6,609 bytes | 1,940 bytes |

The 0x2c20853 GOT call resolves through 0x64e7a90. The guard's
+0xe9 field directly names the 577-byte find definition. Its five
memcmp references place through 0x64dfb50. In the three-unit control, the 460-byte guard's own +0xc0 field
names the 243-byte tree search, distinguishing it from the scalar
146-byte search. Its +0xf6 field calls a five-byte find wrapper whose
PLT32 at +1 names the same unplaced 577-byte deque body. The tree
uses one memcmp field at +32 and has a matching 76-byte FDE. Those
offsets describe the control object. The 460-byte guard receives no
credit. All three distinct qualifying bodies pass full placement, first-byte corruption and omitted-field checks.
The 84-byte guard and 76-byte search FDEs pass CFI comparison.
The guard also matches the 36-byte LSDA. The first getter spelling
moved the unwrap column by five and failed at 0x648b990. Importing
UnknownPdi and setting the column explicitly recovers 11:29. The
combined source also places the mutable lookup at 17:33. These are
source coordinate constraints.

The guard's +0x3e and +0x19f references name the same destructor as
the vtable at 0x648c5f8. The +24 Debug symbol resolves to a saved
definition in the separate cap link with the same object text as
the earlier error comparison. The library has its own local drop
definition, which fails the length check. [Records](shared.json)
keep those misses and the three-unit guard negative alongside the
three distinct complete comparisons. The [log](shared.log) reports sizes in
guard, apply, error drop, tree search and find order. No new window
or integrated link credit. The 142-address total above excludes
this separate admission experiment.

After the args prerequisites, use rustc 1.95.0, edition 2024,
opt-level 3, PIE, checked overflow, inline threshold 70, library
object output and one or three CGUs. Nothing linked is executed.

~~~sh
p=research/work-items/RE-010-dex-cap-tree
python3 -Bu "$p/shared.py" work/dex-cap-error >work/dex-shared.log
cmp "$p/shared.log" work/dex-shared.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Next compare the shared layout in a ThinLTO link with separate
codegen units for the two callers. The 834-byte caller and 842-byte
destructor still require the other configurations described above.
