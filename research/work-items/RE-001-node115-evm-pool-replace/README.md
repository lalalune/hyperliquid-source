# RE-001 #3929 · Resolve the EVM pool replacement extent mismatch

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF VAs with exclusive ends. Source baseline 8fd44d014f76edd6837c2516e6567d6e6cf8753d
plus the [pruning packet](../RE-001-node115-evm-pool-prune/).
Inventory baseline c4898211e5a91753f8175161261137a5c96d13eb plus that packet.

## Result and interpretation

The [count probe](../RE-001-node115-evm-pool-count/) left a 270-byte
candidate for 0x4210ce0..0x4210dfe. [replace.rs](replace.rs) now gives
the complete 286-byte FDE. Two eight-unit builds agree on all eight
local crate object hashes. 258/286 positions agree raw. All 258 bytes
outside seven four-byte PLT32 or GOTPCREL fields agree. No raw-equal
body. [body.bin](body.bin) contains the compiled bytes and
[records.json](records.json) contains target bytes, disassembly, raw
comparison, masks, destinations, complete negative candidates and xrefs.
No same-length FDE has identical target bytes.

Nine calls reach slot 0x64e6e30. Their sites and containing functions
are recorded under trace.callers. At entry the count at +32 and
incoming length at +16 are added. Two cmovae instructions at 0x4210d00
and 0x4210d07 select the sum over the all-ones default when there is
no carry. The Rust probe represents this as a fast path for an increment
within the remaining capacity and a checked fallback on overflow.
The two tests are logically redundant. This is a code generation
witness for unsigned saturation. The original expression is unknown.

The copy of the vector header precedes the map call at 0x4210d30.
An absent old vector skips the subtraction. An existing one contributes
its old length, saturating at zero on borrow at 0x4210d50. At maximum
count, one incoming and one replaced give maximum minus one. This
distinguishes update order from subtracting the old length first.
Old elements have stride 352 and a signed transaction at offset 16.
Both the normal and unwind loops reach 0x3d85960.

## Helper closure and controls

The probe uses the signed transaction and timestamp from the
[queue](../RE-001-node115-evm-pool-queue/) and the
[map insertion model](../RE-001-node115-foundation-l1map-insert-calls/).
The batch wrapper and auxiliary entry, vacant insertion, vector drop
and wire drop instantiations are probe choices. The actual operand
symbols, including the two distinct vector drop symbols, select these
comparisons in the same build.

| Insert chain | Equal raw positions | Equal outside compiler fields |
|---|---:|---:|
| 0x3ce37d0 map insertion | 452/504 | 448/448 |
| 0x3cd2170 entry | 1055/1096 | 1052/1052 |
| 0x3707410 tree insertion | 343/387 | 343/343 |
| 0x3cef090 first vector cleanup | 172/194 | 170/170 |
| 0x3f1dbf0 second vector cleanup | 170/194 | 170/170 |

The two cleanups have identical unlinked bodies and distinct target
displacements. Each calls 0x3d85960 at operand offsets 49 and 145.
Those four calls and the two in replace all resolve to the same Rust
symbol in the probe. It has 752 bytes against 748 at the destination.
It qualifies against 0x4233530, which is the wrong call target.
The separate [drift build](../RE-001-node115-evm-pool-drift/) supplies
a 748-byte comparison. Also open are the deque insertion at 0x4547d00
(291 versus 292) and the path in Location 0x647dc88. The message, line
64 and column 17 agree, but the source path spans 99 bytes versus 24.
No new registrations for helpers.

A direct saturating_add in this configuration inlines insertion and
yields 697 bytes. Replacing old-length subtraction with addition keeps
286 bytes but differs outside the relocation fields starting at +27.
Replay checks slot and import bindings, all addends, shifted starts,
truncation and bit changes at every position including operands. LSDA
bytes and CFI outside pointers agree. No final link or data identity
claim. Next try to reproduce the 748-byte cleanup together with both
vector drop paths and the 504-byte map insertion.

## Distinct vector growth during pool trimming

The adjacent 0x42119d0..0x4212262 consumes 352-byte pool elements but
builds a second vector. At 0x4211ca4 the copy size is 384. A subtraction
at 0x4211e80 selects 100 on borrow. The call at 0x4211ef0 reaches
0x43bc750 via RELATIVE slot 0x64ea698. This is the only resolved caller.
The pop loop starts with 5001, decrements before checking zero and
processes at most 5000 elements. Its index scales by 3 then 128.
It copies 336 bytes at +0, loads the timestamp at +344 and a 20-byte
address at +356, and passes zero in R8D to [pool insertion](../RE-001-node115-evm-pool-insert/)
at 0x421204a. These operations support [grow.rs](grow.rs), with a u64
at +336. The inferred purpose of that word is a nonce difference.
The larger sort key and complete caller are still open.

The complete 100-byte RawVec grow_one at 0x43bc750..0x43bc7b4 has 94
raw positions equal and 92/92 equal outside two compiler relocations.
It doubles capacity with minimum four, passing alignment 16 and size
384. The same build qualifies the already registered 233-byte
finish_grow at 0x43bd550, 217 raw and 217/217 fixed. Its four GOT
slots are checked against rallocx, realloc, mallocx and malloc.
Both functions have matching CFI outside pointers and padding and no
LSDA. [growth.json](growth.json) retains both comparisons, caller
instructions, all six fields and three same-length controls.
[growth.bin](growth.bin) contains only the new alloc body.

The append symbol selects the matching instantiation. The 336-byte
transaction and 352-byte pool item controls both fail at +46. The
address control fails at +40, +46 and +47. A single-layout experiment
emitted only 38 bytes. The additional reserve and push users keep the
generic allocator path. Using the default GlobalAlloc reallocation
instead of the existing explicit realloc adapter emitted 349 bytes for
finish_grow. No allocator implementation, new first-party trim window
or second finish_grow credit is claimed.

## Inventory effect

The [3634-member inventory](../RE-001-node115-evm-pool-prune/members.tsv)
and its xrefs retain every address and extent. records.json inventory
pins its digest, supplies the single replacement row keyed by start
and recomputes the seven splits. EVM retains 582 provisional members
with 170 raw, 361 relocation-qualified, zero extent misses and 51 open.
The growth dependency stays outside the first-party totals. The seven areas now have 996 raw, 2482 relocation-qualified, two
context-only, six extent misses and 148 open in that frozen join.
Unassigned reachability and unresolved dispatch remain. No gate or
total_function_windows change.

## Updated seven-component inventory

[Inventory replay](inventory_check.py) uses the generated comparison
catalogue at 3cacac2966956ef550cb286e82f4965cff4adae5. It supersedes
the frozen count above for this snapshot. [Members](members.tsv)
takes verified whole-FDE registry assignments, retains unregistered
proposals from pruning, and carries the four
[glue exclusions](../RE-001-node115-seven-drop-owners/) forward.
It checks the replacement bytes again before applying the new result.
[Changes](changes.tsv) shows 86 additions and 68 transfers out,
including 15 to dependencies. The remaining ten changes affect the
comparison or evidence for a retained address. A transfer carries
the new registry owner, with dashes in the final two columns.

Each proposed denominator counts physical start/end pairs once. A
raw_group joins identical byte sequences across the entire FDE set by
lowest VA. 53 members have a peer. Matching several source types to
one range adds no members. Distinct instances with identical bytes
remain distinct. Raw and reloc use catalogue criteria, including prior
shared-source and placement qualifications. In particular 0x449fd20
and 0x549e040 now have raw matches using ELF witness placements. Both
reference Hip3Deployer. Their older context-only results receive no
extra credit. The placement_label field records explicit mentions of
placement in source_kind, which is not an exhaustive provenance test.

| Component | Proposed | Raw | Reloc only | Extent miss | Uncompared | Near | Through dependencies |
|---|---:|---:|---:|---:|---:|---:|---:|
| bridge | 348 | 144 | 192 | 0 | 12 | 46 | 74 |
| evm | 590 | 170 | 371 | 0 | 49 | 298 | 471 |
| staking | 749 | 329 | 402 | 6 | 12 | 37 | 86 |
| dex-registry | 645 | 182 | 459 | 0 | 4 | 221 | 308 |
| l1-shared | 601 | 47 | 507 | 0 | 47 | 681 | 867 |
| info-api | 549 | 99 | 450 | 0 | 0 | 123 | 261 |
| evm-rpc | 170 | 10 | 146 | 0 | 14 | 179 | 442 |
| Total | 3652 | 981 | 2527 | 6 | 138 | — | — |

[Inventory results](inventory.json) cover 4,801,791 bytes. The six
unsuccessful comparisons include four registered extent mismatches
and two prior staking probes. Join the 3,443 retained
[original operand rows](../RE-001-node115-seven-component-closure/xrefs.tsv)
with 209 [additional rows](extra-xrefs.tsv) by component and start in
member order. The replay re-derives this stream and records its digest,
including direct and GOT transfers, possible vtables, relocated function
pointers and unresolved indirect sites. The member table repeats panic
Location and string evidence and samples incoming references.

[Paths](paths.tsv) gives one path per component and reachable
unallocated FDE, 2,509 rows over 2,194 distinct starts. Near stops
at any registered body outside the seeds. The last column continues
through dependencies. The path uses f for code and d for data objects,
and prefers a path that needs no dependency traversal. [Outside](outside.tsv)
details the near set with local callers, operand sites and shared or
exclusive reachability. The stop set predates both registrations here,
so the growth helper is visible as a former exclusive edge from
0x42119d0. Its alloc classification excludes it from EVM membership.

These are provisional proposals. A shared data object or inlined
Location can cross component boundaries. For example, 0x3879900
reaches 0x38e06a0 via data object 0x646e550. The latter references
a dex-registry Location at 0x648b990. Reachability alone does not
assign it to EVM. The 3,854 indirect sites, data object cuts, non-FDE
code and outstanding ownership decisions preclude a full identity
claim even where every proposed member has a comparison.

## Replay

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0. Reuse the queue's two locked offline
dependency builds. Rust 2024, opt-level 3, overflow checks, ThinLTO,
eight codegen units. No probe or captured program runs.

~~~sh
p=research/work-items/RE-001-node115-evm-pool-replace
bash research/work-items/RE-001-node115-evm-pool-queue/build.sh
bash "$p/build.sh"
python3 -B "$p/replay_replace.py"
python3 -B "$p/growth.py" --cache
python3 -B "$p/inventory_check.py" --cache
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_vaults_registry_i3925.py tests/test_byte_window_overlaps.py tests/test_mempool_txs_record_115.py tests/test_rust_core_p06_stable_sorts_115.py
make verify catalogue-check reproduce
~~~

The frozen Git revision must be available. Use --cache only after
scanning this target. Regenerate the two comparisons with --write
--register, the inventory with --write and then run make catalogue.
