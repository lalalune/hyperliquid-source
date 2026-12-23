# RE-010 #3925 | Deposit amount calls at 0x44ada53 and 0x44adc67

Vaults, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. MIT reconstruction. The deposit harness and batch 3 inputs
are from 99dbb52ccc. The share-floor and split evidence is adjacent
work and does not supply a compiled input.
Can the linked deposit probe replace the amount stub and both account
lookup stubs while preserving the calls, lazy defaults and table traversal?

## Evidence

Both calls in [0x44ad9e0, 0x44ae31f) resolve to [0x44a9430, 0x44a97af).
The first receives the address at vault +0x8c. The second receives a
20-byte stack copy from the parent child set. See the
[deposit probe](../RE-010-i3925-vaults-deposit-snapshot/) and
[amount observations](../vaults-amount-helper-115/).
The original linked deposit probe had a 75-byte stub. The separate
[batch 3](../RE-007-node115-vaults-identity-batch-3/) matched the
895-byte helper with both address lookups stubbed. This build links
all three bodies and the caller together.

The direct calls at 0x44a945f and 0x44a94ca reach distinct get functions.
Their singleton paths address keys at +128 and +88 in 152-byte and
112-byte rows. For longer maps both call 0x4717440. The count passed
to the writer at 0x47174b4 is 20. The lookup calls then select different
table searches at 0x3ee6740 and 0x3ee69c0. The two sorted deque searches
in the amount function instead use the same eight zero bytes at 0x459348.

The LazyLock state checks precede selection of the lookup result. Nonzero
state at 0x64fdaf8 or 0x64fd9a8 takes the Once path through slot
0x64df9f0 even on a hit. Both initial states are 3. The two cell payloads
at 0x64fda80 and 0x64fd958 span 120 and 80 bytes. Their first words
relocate to 0x44e9f40 and 0x3d25c00. The two closure vtables at 0x648c498
and 0x6476b20 each have header (0,8,8) and two function pointers.
Both entries of each table call through [rbx] on the initialization
path. The comparison checks each entry and each default separately.
It does not infer which method Once actually dispatches.

## Implementation and comparison

[amount.rs](amount.rs) and [base.rs](base.rs) adapt the MIT batch 3
harness with the [default layouts](../RE-004-node115-defaults-and-chain-next/)
and [typed lookup strategy](../RE-002-node115-indexmap-key-link/).
The key wrapper hashes the raw bytes. Passing it by value into the
perpetuals accessor keeps the copy before the accounts address calculation.
The totals stub takes the state prefix by reference to preserve the stack
argument and the indirect call. The deposit caller uses the strict
1e-7 floor and checked_ratio from src/vaults. Eleven CGUs and additional
lookup consumers are build hypotheses. The 16-byte consumer exercises
a different key width. Five controls isolate changes in the linked image.

[map.rs](map.rs) specializes the [snapshot](../RE-010-i3925-vaults-deposit-snapshot/)
constructor to amount rows. For duplicate keys the stable sort and swap
retain the last value. At 0x44ade1e the caller reaches the 354-byte
constructor at 0x3bcc440. At 0x3bcc55f the sort goes through 0x64e92d8 to
0x36f5260. After deduplication the branch for more than 64 unique rows
reaches the tree constructor at 0x3883480 via the call at 0x3bcc4e6.

The tree constructor collects the vector at 0x3883496. It takes the
empty path on zero rows and skips sorting on one row. For 2 through 20
it calls the same insertion sort at 0x436e0a0 as the outer constructor.
The larger sort at 0x38835c9 goes through a different slot at 0x64e56e8
to 0x37022f0. In sorted both large sorts measure 295 versus 268 bytes.
The replay rejects merging their slots or destinations. At 0x3883538
the call to 0x358b000 passes the root, iterator and length by reference.
The bulk insertion comparison covers all 2,365 code bytes. The verifier
also checks three assertion strings, four node.rs locations and five protected calls.
Its frame has four extra zero padding bytes in the probe. This links
the [foundation comparison](../RE-001-node115-foundation-map-promotion/)
to the deposit caller without reassigning ownership.

The two sort drivers have distinct slots. The vector path goes through
0x36f5260 and calls 0x3e50b90 at 0x36f5307. The tree path goes through
0x37022f0 and calls 0x3ead4c0 at 0x3702397. The inner loops each measure
1,683 bytes in the node. The default base crate build yields 1,697.
Keeping eleven binary codegen units and selecting six for the base
crate recovers both loops at their full extents. Each agrees on all
1,639 bytes outside the eleven GOT references. The control retains
both full mismatches and their links in default_base. Each makes
eleven calls. Five are to memcmp and two to memcpy. The four remaining
calls at offsets +402, +1107, +1224 and +1659 go through one GOT slot
per loop. The replay records all seven driver calls and eleven loop
calls separately per path. It retains both unmatched drivers without
an aligned score or unwind claim.

| From drift loop | GOT slot | Quicksort FDE | Recursive call | Fallback to loop |
|---|---|---|---|---|
| 0x3e50b90 | 0x64e9eb8 | [0x42bb970, 0x42bbf64) | 0x42bbccf | 0x42bbeeb |
| 0x3ead4c0 | 0x64ea540 | [0x4285350, 0x4285944) | 0x42856af | 0x42858cb |

The relocation masks alone cannot determine which quicksort belongs to which
caller. Each recursive call goes through its incoming slot. The direct
fallback reaches the originating loop. Redirecting either slot by one
byte in either image fails the recursion check, as does substituting
the other quicksort address. Both quicksort bodies
use the same two references to quicksort.rs at 77:31 and 71:23,
the nine-byte message at 0x7c95f1 and the same two local helpers.
The pivot at [0x4359150, 0x435922c) calls itself three times. All three
relative displacements are raw equal, so the omitted-field controls
also check the list against the compiler relocation offsets. The small
sort at [0x4390c40, 0x4391302) protects the call at 0x43912dc through
0x64dfb58 to 0x1686060. The compiler names panic_on_ord_violation.
The landing pad at 0x43912e4 copies back and resumes unwinding.
The [core sort replay](../RE-002-node115-core-sort-link/) supplies
a separate placement for generic sort methods. Here the two cycles
are reached from the actual map constructors in the Rust deposit
probe. No bytes or placements are imported from that replay. The pivot and small sort each count once.

The mixed storage accessors at 0x3f170d0 and 0x3f19c20 have different
extents in the probe. Each still has two direct calls and a final indirect
expect failure. The replay follows those operands without comparing
aligned bytes in either accessor. The error message is the same 20 bytes
at 0x7c624d. The location at 0x647dc88 names base/src/l1_map/entry.rs
line 64 column 17. The probe reports bin/src/vault/l1_map.rs line 166
column 63. The ring inserts at 0x4546c80 and 0x454e1d0 measure 254 and
277 bytes in the node, one byte longer each than in this build.

On the tree arms, 0x3f17134 reaches 0x3710a80 for the amount row and
0x3f19c89 reaches 0x370bff0 for the follower row. Their calls at
0x3710ad3 and 0x370c04b reach distinct recursive insertion routines.
Both reference the allocator entry.rs location at line 416 column 46
and enforce the same edge-height and slice-length assertions.
The two recursive bodies each have six protected calls. Their different
sizes and 42 versus 41 relocation fields are preserved. Neither is
treated as a copy of the other.

| Probe | Compiler context | Observation |
|---|---|---|
| prior | 12 CGUs, second base sort user | 354-byte map, 383-byte tree with direct sort |
| direct | prior without second sort user | 352-byte map with direct sort |
| control | prior without 16-byte lookup user | 355-byte hash instead of 363 |
| single | 11 CGUs, also collect a vector into a tree in base | 353-byte map, 384-byte tree with indirect sort |
| linked | single plus vector input to the hybrid map | 354-byte map and 384-byte tree, both indirect sorts |
| sorted | linked with six base CGUs | both drift loops and both quicksort paths match outside relocations |

The second tree consumer and vector input are compiler context probes.
The prior-to-single transition changes both partitioning and source.
The linked case takes the address of the specialized FromIterator method
in the harness. It leaves the actual deposit input as the follower iterator.

| Target FDE starts | Bytes | Raw equal | Equal outside RELA |
|---|---:|---:|---:|
| 0x44a9430 | 895 | 788 | 787 |
| 0x4716be0, 0x4716cc0 | 419 | 391 | 387 |
| 0x4717440, 0x45927a0 | 834 | 831 | 830 |
| 0x3ee6740, 0x3ee69c0 | 616 | 552 | 552 |
| 0x45584b0, 0x455b7b0 | 573 | 573 | 573 |
| 0x44e9f40, 0x3d25c00 | 127 | 127 | 127 |
| 0x44dd1b0, 0x44db370 | 276 | 252 | 252 |
| 0x3ced300, 0x3c4c590 | 204 | 180 | 180 |
| 0x3bcc440, 0x3d99730 | 666 | 637 | 634 |
| 0x4563a70, 0x4521cc0 | 471 | 432 | 431 |
| 0x436e0a0 | 257 | 253 | 253 |
| 0x3cd3dd0, 0x3cd3550 | 2222 | 2152 | 2150 |
| 0x44e42a0, 0x44e46e0 | 245 | 229 | 229 |
| 0x3883480 | 384 | 351 | 348 |
| 0x3d79150 | 358 | 327 | 326 |
| 0x358b000 | 2365 | 2260 | 2257 |
| 0x43bd910, 0x43bd550 | 375 | 349 | 347 |
| 0x3710a80, 0x370bff0 | 639 | 593 | 591 |
| 0x34da2f0 | 3011 | 2843 | 2843 |
| 0x34e2b60 | 3599 | 3436 | 3435 |
| 0x3e50b90, 0x3ead4c0 | 3366 | 3278 | 3278 |
| 0x42bb970, 0x4285350 | 3048 | 2927 | 2920 |
| 0x4359150 | 220 | 212 | 200 |
| 0x4390c40 | 1730 | 1698 | 1698 |
| 39 distinct FDEs | 26900 | 25671 | 25628 |

In sorted, six raw-equal and thirty-three relocation-qualified only. The shared amount,
hash and writer each count once. [records.json](records.json) retains
the bytes, extents, 318 four-byte PC32, PLT32 or GOTPCREL fields and
their destinations. All 25,628 remaining bytes match. Compiler call
targets follow actual linked operands with ELF symbol, relocation
and dynamic pointer checks. The twenty-nine helpers without LSDA have equal CIEs
and FDE bytes from offset 12 onward, excluding length, CIE link and
initial PC. Both constructors, vector conversion, bulk insertion, shrink, two entry
bodies, both recursive insertions and the small sort have matching
LSDA bytes and protected actions. Their frame checks exclude the
personality and LSDA references after resolution, plus trailing zero
padding. The constructor protects the shrink and sort separately,
with landing pads at +313 and +298. Library location comparisons strip path prefixes
through the indexmap or hashbrown crate directory. The two quantity
location strings differ. Distinct node copies of Once locations can
share one probe location.

The enclosing deposit caller remains unmatched at 2341 versus 2367 bytes.
Capstone yields 534 versus 543 instructions. SequenceMatcher aligns
468 with the deposit probe's mnemonic, branch and RIP conventions.
All 19 calls retain their roles and forms, including eight protected
calls with matching actions. The probe preserves call order, including
the overflow report before the first unwrap. Both amount edges use one
symbol. At 0x3905690 equal length hides 769 differences outside
compiler fields in this build. The replay preserves these unmatched
938-byte bodies. The first different byte at +23 belongs to the zero-length branch.
At +0x32 the node jumps on null to +0x13b. The probe jumps on non-null
to +0xcf. The node clears the two cursor words and also zeroes the
index and height registers at +0x1cf and +0x1d2. The probe clears the
words at +0xcc and reloads them at +0xcf and +0xd3. No block reordering
or instruction substitution enters the score. The collector at 0x3dda220
still measures 894 versus 910 bytes. The 256-byte default and 296-byte insert compile
to 276 and 303 bytes. No credit transfers from other builds.

## Separate ring and iterator build

[ring.rs](ring.rs) moves the follower record to the base crate and
adds a push_back consumer for each row width there. The hypothesis is
that the one-byte shortfall in each insert comes from using a direct
growth call. With seven codegen units and the alignment
consumers below, both calls use the GOT.
The 32-byte amount ring uses slot 0x64eabf8, the 72-byte follower
ring uses 0x64eae90. The callees use different grow_one slots at
0x64e67d0 and 0x64e66c8. Each reaches its own
100-byte function. Both call 0x43bd550, also reached from 0x43bd910 in
the primary build. The ring growth frame at 0x455e070 has four extra
trailing zero bytes in the probe. Its frame instructions agree. Nine memmove references per wrap_copy resolve
to the external symbol. The implementation of memmove is unverified.

The ring7 control has only the two additional push_back consumers
with alignment eight. The two grow_one bodies measure 94 bytes each.
They pass row width in r8d. Their shared finish_grow measures 161 bytes.
The aligned build retains two more consumers via function pointers in
main, one for u32 and one for a 64-aligned row. [alignment.rs](alignment.rs)
exercises the allocator with different alignments. Neither row type is
assigned to a vault. The explicit alignment argument returns in r8d,
with row widths 32 and 72 in r9d at 0x43bbe4c and 0x43bc31c. Both
functions request max(4, twice the old capacity). The shared helper now
measures 233 bytes. See the [ring growth model](../RE-010-i3925-vaults-rebuild-ring-growth/)
for successful relocation of the 32-byte rows.

The replay follows 0x44ade3a through 0x3f17177 and 0x44ae097 through
0x3f19ceb. The intermediate accessors now measure 515 and 600 bytes.
Only the ring call in each accessor is paired in this build. Calls at
0x44adf28 and 0x44ae116 and both cleanups use one consuming tree step.
The final traversal at 0x44ae243 uses the borrowed step. In this build
both steps match outside relocations, including the null-test direction
and cursor reset that differ in the eleven-unit build. Their unwind
tables agree, each with one protected call.

| Target FDE starts | Bytes | Raw equal | Equal outside RELA |
|---|---:|---:|---:|
| 0x4546c80, 0x454e1d0 | 531 | 487 | 483 |
| 0x4571a10, 0x4571f10 | 1352 | 1280 | 1280 |
| 0x455e070, 0x45614a0 | 307 | 283 | 283 |
| 0x3905690, 0x37c2a90 | 1494 | 1446 | 1446 |
| 0x44e42a0, 0x44e46e0 | 245 | 230 | 229 |
| 0x43bbe20, 0x43bc2f0 | 200 | 188 | 184 |
| 0x43bd550 | 233 | 217 | 217 |
| 13 FDEs in aligned | 4362 | 4131 | 4122 |

All thirteen are relocation-qualified only. The two cleanups and
finish_grow repeat earlier targets. Across both builds there are
49 distinct helper addresses spanning 30,784 bytes. No single build matches that union.
The aligned caller is 2,296 bytes with 18 calls. Seven selected edges
are checked. With the two eight-aligned consumers and ten codegen
units, the ring10 control has 19 calls, a five-byte tree_next
and 769 differing non-relocation bytes in the 938-byte consuming step.
These results demonstrate compiler sensitivity. They leave the original
partitioning unresolved.

## Distinguishing the sort drivers

The two 268-byte wrappers already have generic rust-core matches in
[Wave 20](../RE-002-node115-hashbrown-wave20-drift-link/). Here both
are compiled from the deposit's typed rows in one linked ELF. The
constructor edges select them without a search over candidate bodies
or placements. The probe uses five base CGUs at optimization level 2
and eleven binary CGUs. Only the binary optimization level changes
between drivers2 and drivers3. These settings are hypotheses.

| Target path | drivers2 constructor | Probe GOT | Probe driver | Probe loop |
|---|---|---|---|---|
| 0x3bcc440 → 0x36f5260 → 0x3e50b90 | 0x389f0 | 0xcc578 | 0x300f0 | 0x2f990 |
| 0x3883480 → 0x37022f0 → 0x3ead4c0 | 0x3c4a0 | 0xcc570 | 0x2ffe0 | 0x2f450 |

In drivers2 each 268-byte body agrees on 240 bytes. All 28 differences
are in seven four-byte RELA fields at offsets 104, 129, 168, 195,
226, 256 and 264. Both paths check allocation failure, malloc,
the direct drift call, sized free, allocation failure again, cleanup
free and unwind resume in order. Neither wrapper is raw equal. The
protected call at +167 lands at +230 on unwind, action zero. Both
20-byte LSDAs match. The frame comparison above applies here too.
The probe at 0x300f0 has four extra trailing zero bytes in its FDE.
The checker rejects swapping either probe slot to the other driver
or assigning either loop to its twin. It also rejects 536 single-byte
mutations, 14 field omissions and two truncations.

The drivers3 control retains both 268-byte extents. At +61 it takes
the allocation branch on an unsigned comparison greater than or
equal to 129. The node jumps to the stack path below 129. This moves
the first error operand from +104 to +114. Both complete comparisons
fail. Both inner loops in drivers2 are only 1,333 bytes. The deposit,
map and tree measure 2,277, 330 and 425 bytes in that build. No
caller or loop match is carried over. The three positive builds
together cover 51 distinct helper FDEs and 31,320 bytes after removing
overlaps. These are local comparison totals with no new registry credit.

Both clean builds reproduce the entire drivers2 image
(`0b73a514b092e563c1cd06be1b775fd051863dfa3a67bead8fdd93495a9ed2c6`)
and the drivers3 control
(`322ce0ab24655fab8b401f480279475f615917a5e1ad18e01c410b7c53aafdcd`).

## Paired demotion through 0x3dd65d0 and 0x3dd3680

The [follower demotion](../RE-001-i3925-vaults-follower-demotion/)
comparison constrained the second twelve-byte field of the follower.
Can a single time type explain the collector while retaining the two
entry bodies and the earlier linked amount and sort matches?
[niche.py](niche.py) changes only the first word of Time to NonZeroU32.
The deposit initializes both fields from the same input. This tests a
sufficient Rust layout. There is no evidence here that the first word
of the **first** copy must also be nonzero in every stored record.

At 0x44ade30 and 0x44ae056 the deposit calls the separate amount and
follower entry functions. In both functions +196 calls the collector,
+326 calls the consuming step, and +385 calls a ring search. A second
step call is at +694 or +710. In each collector five calls, including
cleanup, reach the same step as its own entry function. The amount
step is also reached at 0x44adf28 and 0x44ae116 in the deposit. The
verifier follows the edges in each linked image and rejects switching
any of those ten collector calls to the opposite step.

At 0x3dd3809 the bytes 8b4c1024 load the word at value +36. The test
85c9 and branch 7448 exit the loop on zero. At 0x3dd3846 the store
894dfc writes that word at row +60, and the output advances 72 bytes.
With plain words the follower collector measures 753 bytes. The
NonZeroU32 build yields all 769 bytes outside the stated relocation
differences. In the eleven-unit plain and marked builds, the deposit
and follower entry bodies are unchanged outside 30 and 9 RELA fields
respectively. Their lengths alone cannot distinguish the layouts.

| ELF VA | Length | Raw, 11 CGUs | Raw, 7 CGUs | Equal outside RELA per match |
|---|---:|---:|---:|---:|
| 0x3dd65d0 | 657 | 607 | 610 | 601 |
| 0x3dd3680 | 769 | 719 | 719 | 713 |
| 0x45525a0 | 459 | 439 | 439 | 439 |
| 0x45578e0 | 492 | 472 | 472 | 472 |
| 0x3cd3dd0 | 1103 | 1068 | extent 1600 | 1067 |
| 0x3cd3550 | 1119 | 1084 | extent 1609 | 1083 |
| 0x3905690 | 938 | unmatched | 906 | 906 |
| 0x3913600 | 938 | extent 958 | 906 | 906 |

[niche.json](niche.json) records six full FDEs per marked build before the child experiment, all relocation-qualified
only. With eleven binary CGUs the six agree on 4,375 bytes outside
56 four-byte fields. The deposit still has 19 calls and measures 2,341
bytes. The verifier also repeats the primary 39 comparisons with this
layout and retains their addresses, raw counts and a digest of that
replay. The two entry functions overlap. This gives 43 distinct matches
in one image, 29,277 bytes. With seven binary CGUs the six agree on
4,037 bytes outside 54 four-byte fields. The caller measures 2,296 bytes
with 18 calls, and only the listed edges through the two larger entry
functions are checked. The two consuming steps have different first
free operands at +229 and +233. Both use the same two navigate.rs
locations. Each collector has seven protected calls and each consuming
step has one. Frame comparison follows the primary rules above. At
0x3dd3680 the seven-unit probe has four more trailing zero bytes.
The checks include one bit change per byte, single field omissions
and a truncation per comparison.

Across this packet's builds the two collectors, two ring searches
and follower consuming step add five distinct helper addresses to
the earlier 51, yielding 56 disjoint FDEs over 34,635 bytes. All retain
existing ownership. There is no registration or gate change. The separate
[snapshot collector](../RE-010-i3925-vaults-snapshot-collector/)
adds one different extent. The original time representation, demotion
allocator behavior, occupied accessors and complete deposit remain open.

### A second child iterator consumer

In niche7 only one unwrap failure call remains in the deposit. Keeping a
separate BTreeSet iterator consumer in the binary crate restores the
second one. This changes compiler context and adds no call to the source
deposit method. Both builds of child have SHA-256
d6335c778ea7b957e89c5e73d49e21e224404fbba0d4626db051e7cbb1802c5b.
All 19 call forms now agree in order with the node, including the two
unwrap calls through 0x64df830. The eight protected calls agree on
destination roles and actions. The deposit still measures 2,325 versus
2,367 bytes. No whole-caller match is claimed.

The call at 0x44ae243 and both calls at 0x3dda29d and 0x3dda483
reach the same borrowed iterator at 0x37c2a90. In child the three
calls resolve to 0x395c0. It agrees on all 540 bytes outside four
relocations. The constructor and collector on this path measure
357 and 894 bytes versus 354 and 910. The entries measure 1,600
and 1,609 bytes. In this image both demotion collectors and both
consuming steps still match, as do the two ring searches and both
cleanup functions. The nine FDEs cover 5,054 bytes, 4,821 raw-equal
positions and 4,806 equal outside 62 fields. All nine repeat addresses
above. The original compiler partition and the reason for the
additional child-set consumer remain unknown.

## Reproduce

Repository root, fresh output paths, Linux x86-64, rustc 1.95.0
(59807616e), LLVM 22.1.2, Python 3.12.3, pyelftools 0.33, Capstone
5.0.7. Release opt-level 3 unless noted, checked overflow, ThinLTO, retained
link relocations. Cargo.lock SHA-256
`3f0dbdf8fad9afc9de98ed4dcfe9dbfa4d91b240449cc3076ae0477c92b2950f`.
Requires cached locked sources including indexmap 2.10.0,
hashbrown 0.15.2 and tikv-jemallocator 0.6.0. Only Rust tests run.

~~~sh
set -eu
q=research/work-items/RE-010-i3925-vaults-deposit-amount
(cd "$q" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2024 --check "$q/amount.rs" "$q/base.rs" "$q/map.rs" "$q/ring.rs" "$q/alignment.rs"
mkdir -p work/v152
python3 -B "$q/build.py" work/v152/k work/v152/l >work/v152/buildwide.log 2>&1
grep 'test result:' work/v152/buildwide.log
python3 -B "$q/check.py" work/v152/k work/v152/l >work/v152/wideboth.json
cmp "$q/records.json" work/v152/wideboth.json
rustfmt +1.95.0 --edition 2024 --check "$q/niche.rs"
python3 -B "$q/niche.py" work/v152/k work/v152/l >work/v152/niche.log 2>&1
grep 'test result:' work/v152/niche.log
python3 -B "$q/check.py" --demotions work/v152/k work/v152/l >work/v152/niche.json
cmp "$q/niche.json" work/v152/niche.json
~~~

## Results and limitations

The sorted image (SHA-256
`27fe59756382e9f3bcb1ff71e4851cd4ed1a5438d2ff59e903469a664ff51d16`) and the five controls agree byte for byte across builds. The aligned
image (SHA-256
`3a994bee95998ef222926218e4b625f6f5a9462a29046093f73b0f9b19194bd4`)
and ring7 and ring10 controls also agree between builds. The replay rejects one bit flip per helper byte, 318 omitted
fields, 39 truncations, six shifted dynamic targets and four extra
pointers in the primary comparison. The aligned replay rejects an
additional 4,362 single-byte mutations, 60 omitted fields and thirteen
truncations. The tests use the primary source after the build restores
the local follower type. The Rust test covers empty, singleton and two-key maps,
last-byte differences, tree and deque balances, 0/99/100/101/u64::MAX,
and signed and unsigned overflow. A second test checks duplicate runs,
last-byte keys and cutovers at 20/21 and 64/65. The amount test assumes the stub base value 1
and an error for the extra term. The additional niche.rs test passed in both builds for 0, 1, 11, 12,
31, 32 and 33 followers, with minimum and maximum nonzero markers,
ordered values and the strict demotion boundary. The eleven-unit
image SHA-256 is 8aac38130538754f28777bef713d83f4ca9bed2599b33f8a59b962ce9be66522
and the seven-unit image SHA-256 is a38784b8a6a802c79377fea7e04854bcd8687ce9348beb9f97fbb997220af7ee.
Both repeat exactly. No captured program runs.

No registration or gate change. These shared dependency and cross-component
functions retain their existing owners. Types and names are inferred.
Totals, holdings, extra valuation and reporting are stubs. Once,
panic bodies, caller equivalence, whole data layout and the vaults
denominator remain open. Next recover the shared occupied-entry path without duplicating
the post-insertion access in the generated code.

## Both entry accessors reached from the deposit caller

RE-010 #3925, same Linux x86-64 node #115 and digest above. Follow-up
on b9508511bd94cb808bba8baa7f889d609e5c2391 with the two pending
deposit packets. The question is whether one deposit ELF can call both
complete matching accessors with the actual 32-byte scalar and 72-byte
follower rows. Foundation already compares these addresses in
[map layouts](../RE-001-node115-foundation-map-layouts/) and
[dispatch references](../RE-001-node115-l1map-dispatch-references/).
This adds linked caller evidence. No registry additions for either.

After both [fused builds](../RE-010-i3925-vaults-snapshot-collector/)
run the following from the repository root. Each output needs the
corresponding with-tree directory and a fresh with-access directory name.

~~~sh
a=research/work-items/RE-010-i3925-vaults-deposit-amount
rustfmt +1.95.0 --edition 2024 --check "$a/access.rs"
python3 -B "$a/access.py" --build work/v152/k work/v152/l
python3 -B "$a/access.py" work/v152/k work/v152/l >work/v152/access.json
cmp "$a/access.json" work/v152/access.json
~~~

[access.py](access.py) retains each hybrid VacantEntry::insert function
pointer separately and then together. Rustc 1.95.0 ThinLTO uses six base
and two binary codegen units. The paired builds of each variant agree
byte for byte. The final ELF SHA-256 is
`d82da5a270b0c085529245385871c383c643fdb2111405e16df2512a7e4f28b7`.
[access.json](access.json) preserves the complete caller and callee bytes,
source RELA and frame records. The deposit caller at 0x44ad9e0 remains
2,325 versus 2,367 bytes with 19 call forms and eight protected
destination/action pairs. Its two direct calls select the following
whole .text FDEs. The offsets are four-byte fields within each callee.

| Node call VA | Target VA | Probe VA | Raw equal | PLT32 | PC32 | GOTPCREL |
|---|---|---|---|---|---|---|
| 0x44ade3a | 0x3f170d0 | 0x316b0 | 237/256 | 101,168 | 234,241 | 252 |
| 0x44ae097 | 0x3f19c20 | 0x317b0 | 277/296 | 106,204 | 274,281 | 292 |

All 512 bytes outside the ten fields agree. Each body has a common
CIE with its counterpart, equal FDE payload from offset 12 and no LSDA.
The literal, Location and expect references are shared across the two
methods. The Location path and coordinates still differ as described
above. Byte flips at every position, missing fields and truncation fail
validation. With only the scalar consumer the 256-byte body still
qualifies and the follower body grows to 3,992 bytes. With only the
follower consumer the 296-byte body still qualifies and the scalar
body grows to 3,336 bytes. These are compiler context observations.
The original codegen partition and source usage remain unknown.

[access.rs](access.rs) checks both APIs in 90 cases per test run,
covering small and tree storage at 31/32 and 63/64/65 rows, keys
before, within and beyond the populated range, positive-zero defaults,
retained timestamps on hits and writeback through returned references.
All five independent Rust tests passed per build. No captured code ran.

The tree and ring callees remain unequal in this ELF. At 0x3710a80 and
0x4546c80 they measure 3,174/293 and 279/254 bytes respectively. At
0x370bff0 and 0x454e1d0 they measure 3,838/346 and 314/277. The separate
matches array binds these targets to prior records by exact node body.
Across the amount and collector builds there are now 59 disjoint helper
matches over 36,097 bytes, counting each target once. This union is
neither a single linked match nor a component denominator. Whole-ELF
placement, upstream dependencies and the caller remain open. Next
isolate the codegen boundary for tree insertion while preserving both
accessors and the two entry lookups.

## Second host

On 2026-12-22 the builds and every check above were repeated on main
b2524c87ba on another Linux x86-64 host with the same toolchain. All
assertions pass. Its C runtime objects move the linked probe by 32 or 48
bytes in code and up to 544 in data.
The regenerated JSON differs from the retained file only in those probe
addresses, the image digests, raw-equality counts and the raw values inside relocation fields.
So the final cmp holds only on the original host.
