# RE-004 #3908 · Spot TWAP signal cleanup dependencies

Assets, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base f8b2d5e869. Static ELF virtual addresses with exclusive ends.

Can the removal signal use both real compiler-generated cleanup paths
alongside the removal and view functions? The [earlier linked model](../RE-004-node115-spot-removal-signal/)
used an opaque error drop and matched only the tag-4 subset of the event
drop. The [sweep experiments](../RE-004-node115-spot-sweep-trees/)
already placed the error chain in a separate build. Here the complete
event destructor places in the same object as that chain and the
signal. These FDEs already have registry coverage. **No additional windows or gate change.**

## Evidence

Six direct calls at 0x2d2ec26, 0x2d31455, 0x2d3265b, 0x2d329a5,
0x2d34731 and 0x2d34f45 reach 0x2d32af0..0x2d32dde. The E8/E9 scan
decodes hits from their enclosing FDE. Indirect callers remain unknown.
The removal call at 0x2d32b38 passes the account copy and key. On failure
the caller copies 112 bytes from rsp+16 to rsp+512 before calling
0x2df6730 at 0x2d32baa. Removal emits tag 212. Its entry at 0x615964
in the first error table selects the return path at 0x2df68cf.
The caller separately releases a reason with positive byte capacity.

On success 0x2d32c50 and 0x2d32c5f select the running and trigger views.
The growth call at 0x2d32d6b has a landing pad at 0x2d32da7. Its call
at 0x2d32db2 reaches 0x2ddd6e0 with the 712-byte event. The switch at
0x6156d0 selects +0xe3 for the observed tag 4. This frees the view key
and tests the reason. A different arm, +0x11a, iterates over 648-byte
elements. The two cleanup calls in the compiler object refer to local
.text sections. The checker follows those relocations and requires
their definitions in that same object.

| Complete FDE | Raw equal / extent | RELA fields | Table entries |
| --- | ---: | ---: | ---: |
| Error 0x2df6730..0x2df6918 | 448 / 488 | 12 | 156 + 26 + 7 |
| Event 0x2ddd6e0..0x2dddbaa | 1150 / 1226 | 20 | 8 |
| Inner 0x2dfd080..0x2dfd204 | 360 / 388 | 8 | 36 |
| IO 0x2df7230..0x2df7301 | 189 / 209 | 5 | 0 |
| Nested 0x2dffc10..0x2dffcf2 | 210 / 226 | 4 | 0 |
| Event node 0x2df90b0..0x2df91d9 | 253 / 297 | 11 | 0 |
| Recursive child 0x230af10..0x230b039 | 261 / 297 | 9 | 0 |

## Implementation and controls

compose.py specializes the MIT [error layout](../RE-005-node115-error-drop-glue/candidate/src/tags.rs)
to the removal ABI using a 16-aligned non-owning carrier. It uses the
[exchange inline pair and nested layouts](../RE-010-i3919-exchange-flush-records/probe/exch/src/lib.rs)
and the [iterator probe's](../RE-010-i3919-exchange-iter-records/)
PhantomPinned control. many.rs drops the vector elements by index before
freeing storage. Direct Vec drop outlined the loop in a 1232-byte build.
Iterating by reference produced 1226 bytes but advanced by byte count
and matched only 676 raw positions. The index loop preserves the element
count and separate pointer increment. Neither pinning nor the original
variant declarations are established by this experiment.

The first combined build gave a 196-byte event node and outlined the
vector loop. children.rs separates the outer collection from its
recursive contents and drops each initialized slice before freeing the
vector. This reproduces both 297-byte bodies alongside the complete
event cleanup. Calls at 0x2df9110 and 0x2df9180 have object PLT32
operands to the child. At 0x230af70 and 0x230afe0 the child calls
itself. The assembler resolved those two displacements within the
section, so the comparison requires raw equality there. The checker
also verifies each destination. Nested test vectors exercise zero,
one and multiple 168-byte elements. The distinction between the two
Rust types is a model choice.

[comparison.json](comparison.json) retains raw code, destinations, field
offsets, symbols, addends, FDEs, CFI and LSDA call intervals. All 3131
bytes in the table above agree after S+A-P placement of 69 decoded
four-byte PC32, PLT32 or GOTPCREL operands. No additional masks.
The error table base addends are -4, 620 and 724. The 233 reverse PC32
entries must resolve to instruction starts, including every default.
CFI agrees ignoring trailing zero padding. LSDA call-site prefixes
agree. Full action/type tables, personality and linked placement remain
open. The verifier rejects a low-bit change to each source byte, a
one-byte shift of each binding and truncation of each function.
The allocator slot 0x64df4a0 resolves to 0x635de30. The unwind PLT
at 0x63f0a50 uses the _Unwind_Resume jump slot at 0x64ee178.

## Reproduce

Run from the root on Linux x86-64. The script uses the
[locked dependency set](../RE-012-info-error-cleanup-115/Cargo.lock)
from the shared error probe, rustc 1.95.0, 256 codegen units, ThinLTO,
overflow checks and save-temps. It compares two builds, verifies the
retained evidence and executes only synthetic Rust tests. The tests
include all 16 paired map representations, success through both views,
allocated and empty reasons on a miss at keys zero and u64::MAX,
and vector ownership cases. Tool versions and hashes are in offline.log.

```sh
p=research/work-items/RE-004-node115-spot-signal-cleanups
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/spot-cleanups.log
cmp "$p/offline.log" work/spot-cleanups.log
objdump -d -Mintel --start-address=0x2d32af0 --stop-address=0x2d32dde artifacts/node/115/hl-node
make verify catalogue-check
```

Initial recording used check.sh --generate. No captured program ran.

## Limitations

The caller still has 748 compiled bytes versus 750, 112 equal positions.
The r13/r15 assignment, copy schedules and epilogue CFI advance differ.
The earlier instruction and copy-flow checker rejects seven mutations.
No caller qualification follows from matching its callees. Both stores at
0x2d2f510 and 0x2d2d020 and views at 0x2a81550 and 0x2a80cb0 retain
their placements. Four removal subhelpers still differ as logged.

The event children 0x23023a0, 0x2dfdc40 and 0x2e022c0 agree after
placement. The cursor 0x24432e0 has 770 residual bytes out of 938.
The six-unit sweep probe previously matched this cursor with a different
event body. Dynamic drop targets, vtable contents, lookup internals,
external runtime and whole-ELF identity remain open. Next isolate the
tree cursor instantiation while preserving the event and recursive calls.

## Same-build removal and event cleanups

The six-unit build retains the [key sweep](../RE-004-node115-spot-sweep-trees/)
and running-account entry specialization. With these alone, the trigger
removal expanded from 1387 to 2537 bytes through inlining. Forcing the
generic operations out of line recovered the length but introduced
GOTPCREL calls where #115 has E8. [entry.rs](entry.rs) and [lookup.rs](lookup.rs) expose
the two concrete trigger operations independently. The harness retains
the removal function pointer and projects the removed value in the occupied-entry
method. In an exploratory build discarding the entire pair gave 1422
bytes and 1091 equal positions. These are compilation choices, with
no inference about original function names or attributes.

This build places all seven cleanup routines above, both views, both
removal functions and seven tree routines together. The signal remains
748/750 bytes in extent and unqualified. No new windows or twin credit.
The prior sweep needed two configurations to get the trigger removal
and the running account destructor. Its event comparison covered 565
reachable bytes. Here the event comparison covers the full 1226.

| #115 ELF VA range | From | Raw equal | RELA fields |
| --- | --- | ---: | ---: |
| 0x2d2d020..0x2d2d959 | 0x2d32b38 | 2292/2361 | 18 |
| 0x2d2f510..0x2d2fa7b | 0x2d2d049 | 1326/1387 | 16 |
| 0x2442070..0x244241a | 0x2d2f8c6 and 0x2d2fa06 | 906/938 | 8 |
| 0x244ea80..0x244ee2a | 0x2d2d566 and 0x24716a6 | 906/938 | 8 |
| 0x2470130..0x2470559 | 0x2d2d85d | 1041/1065 | 6 |
| 0x247b480..0x247b8a9 | 0x2db1d71 and 0x2db1dfd | 1041/1065 | 6 |
| 0x2442b80..0x2442f2a | 0x2470198 and 0x24701e1 | 906/938 | 8 |
| 0x24432e0..0x244368a | 0x2dddabe and 0x2dddae6 | 906/938 | 8 |
| 0x24722c0..0x247259a | 0x2dfdcf9, 0x2dfdd0c and 0x2dfdd1b | 706/730 | 6 |

The event tail at 0x2ddd957 selects 0x2dfdc40..0x2dfdd2e,
194/238 raw bytes. Its three calls above share one destructor.
[checktree.py](checktree.py) follows the four distinct iterator
symbols and the three map destructors. The 0x642fba8 and 0x642fc20
panic locations point to 0x43a956. Both the path bytes and line and
column pairs (600,48) and (198,39) agree. Slot 0x64df830 resolves
to 0x1680c10.

[trees.json](trees.json) records the seven tree bodies, CFI and LSDA
(20 bytes per iterator and 16 per map). Their comparisons reject
6612 single-byte mutations, 50 displaced bindings and seven truncations.
[removal.py](removal.py) checks the removal bodies against the
[original rebuild](../RE-004-node115-spot-trigger-removal/bodies.bin),
including direct target roles and both frame and exception records.
The 15 synthetic tests include normal and interrupted sweep and
map and ring ownership at lengths 0, 1, 11, 12 and 256.

### Collection and buffer growth in the same build

[collect.py](collect.py) follows the actual removal and lookup symbols,
including cleanup on exceptional exits. The 21 distinct FDEs below have
8617/9151 raw-equal bytes. Applying 141 PC32, PLT32 and GOTPCREL fields
reproduces the remaining bytes. Each binding must match an instruction
operand, relocation kind, addend and expected destination in order.
The checker compares the linked frame programs without trailing zero
padding and the LSDA call-site prefixes. It rejects 9151 one-bit
changes, 141 shifted bindings and 21 truncations. No registry additions.
The generic library bodies include existing dependency coverage.
In particular the slice drop at 0x23261c0 belongs with core drop glue.
Its appearance here does not establish assets ownership.

| #115 ELF VA range | From | Raw equal | RELA fields |
| --- | --- | ---: | ---: |
| 0x2db1cb0..0x2db2088 | 0x2d2f535 | 928/984 | 14 |
| 0x23a8ae0..0x23a8cb8 | 0x2db1ded | 415/472 | 15 |
| 0x26c7130..0x26c726a | 0x23a8c36 | 310/314 | 1 |
| 0x2433b90..0x2433be6 | 0x23a8ae0 | 70/86 | 4 |
| 0x24c55a0..0x24c5767 | 0x2d2d195, 0x2d2d7d6, 0x2db1da4 | 435/455 | 5 |
| 0x2346150..0x2346471 | 0x2d2f821 | 750/801 | 14 |
| 0x237a500..0x237a851 | 0x2d2d4b1 | 798/849 | 14 |
| 0x236de50..0x236e0b2 | 0x2d2d83c | 564/610 | 13 |
| 0x23590b0..0x2359312 | 0x2db1d5a | 563/610 | 13 |
| 0x247f960..0x247fd39 | 0x236de50 | 961/985 | 6 |
| 0x247f4a0..0x247f879 | 0x23590b0 | 961/985 | 6 |
| 0x2307350..0x23073a6 | 0x236de50 | 71/86 | 4 |
| 0x2307630..0x2307686 | 0x23590b0 | 71/86 | 4 |
| 0x23261c0..0x23262f4 | 0x2307350 | 289/308 | 5 |
| 0x2329a40..0x2329b84 | 0x2307630 | 305/324 | 5 |
| 0x23060e0..0x230618b | 0x23261c0 | 164/171 | 2 |
| 0x23063f0..0x230649b | 0x2329a40 | 164/171 | 2 |
| 0x24b16a0..0x24b17d4 | 0x2db1cb0 | 288/308 | 5 |
| 0x24b0880..0x24b092b | 0x24b16a0 | 163/171 | 2 |
| 0x231e050..0x231e0de | all four collectors | 130/142 | 3 |
| 0x231dc90..0x231dd79 | 0x231e0af | 217/233 | 4 |

The ring search compares 20 bytes at each call through 0x64dfb50,
a GLOB_DAT slot for memcmp. The removal and lookup symbols alias
one STT_FUNC extent. Looking up the RELA table by the first symbol
missed 20 bytes at offsets 68, 224, 266, 365 and 408. Matching sh_info
to the shared code section resolves all five. The account collectors
also refer to two names for the same 938-byte iterator at 0x2442b80.
Both alias checks require equal object, section index, offset and size.
The two 610-byte collectors have different cleanup destinations.
The two 985-byte iterator drops resolve separately. No extra credit
for a repeated callee or a second object symbol.

Before retaining Vec reserve specializations, the quantity collectors
had 78 and 77 differences outside the fields. The running-account
collector was 604 bytes. In that build the call omitted alignment 8.
For example 0x234639d sets ecx to 8 and then r8d to 96 in #115.
The smaller calling sequence in the model set ecx to 96. Holding
Vec<Address>::reserve alone restored the three collector bodies but
left 117 bytes for the 142-byte reserve function. The probe varies
element width, zero size and over-alignment to keep the shared generic
reserve and finish_grow paths. Without the 64-aligned example the
growth code had 206 bytes versus 233. A separate synthetic test covers
ordinary growth, length preservation, capacity overflow and alignment.
These probe types constrain optimization and do not identify original
application types. The external allocator implementations remain open.

### Trigger-account lookup and promotion

The call at 0x2d2f535 now selects a fully placed lookup in the
same build. The [foundation packet](../RE-008-node115-l1map-entry-layouts/)
already covers this address. Here the lookup accepts the actual
20-byte account key and the removal model's nested trigger store.
[lookup.rs](lookup.rs) specializes the patched node115-base entry
method directly inside the map module. The method demotes below
32 entries (0x2db1cdd), searches a compact map at 0x2db1da4 and
promotes on a miss above 63 (0x2db1dae). Tests cover both map
representations, sizes 0, 1, 31, 32, 63, 64 and 65, boundary keys,
and preservation of all rows. These fixtures exercise the model only.

Taking both concrete function addresses originally left 38 residual
bytes. Keeping just the removal pointer left three at +0x2ba,
+0x2bb and +0x2bd. In that build JE and JMP reached the same blocks
as the target's JNE and JMP. Moving the same forwarding function
into the map module still left three. Specializing the body there
places both branches at 0x2db1f6a and 0x2db1f6c. Keeping the earlier
six reserve specializations shortened both view functions by three
bytes, so this probe retains just four. All 14 lookup fields and
the [five write paths](../RE-004-node115-spot-sweep-trees/entry.py)
agree. The two calls at 0x2db1d71 and 0x2db1dfd select 0x247b480,
which shares the iterator reached from 0x2470130 at +104 and +177.

The promotion call at 0x2db1ded selects 0x23a8ae0. Its insertion
sort at 0x26c7130 uses the same memcmp slot as the search. Two
insertion-sort names alias one 314-byte section. The alternate sort
slot 0x64e5478 resolves to 0x4f40410. The promotion's two cleanup
calls select 0x2433b90 and continue to 0x2329a40, also reached from
the demotion cleanup. 0x64df490 resolves to 0x141e251. Dynamic
dispatch, complete exception metadata, sort internals, the input collector
and full ELF placement remain open. Next compare the collector
at 0x2364270 called from 0x23a8b0c while retaining this promotion.

Run from the repository root with the same toolchain as above.

```sh
p=research/work-items/RE-004-node115-spot-signal-cleanups
bash "$p/check.sh" --trees >work/spot-cleanup-trees.log
cmp "$p/trees.log" work/spot-cleanup-trees.log
objdump -d -Mintel --start-address=0x24432e0 --stop-address=0x244368a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24722c0 --stop-address=0x247259a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d2f510 --stop-address=0x2d2fa7b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2470130 --stop-address=0x2470559 artifacts/node/115/hl-node
```

Additional static checks used the following commands.

```sh
objdump -d -Mintel --start-address=0x2db1cb0 --stop-address=0x2db2088 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x23a8ae0 --stop-address=0x23a8cb8 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24c55a0 --stop-address=0x24c5767 artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep ' memcmp@'
```

Initial recording used check.sh --trees --generate on base 5d14f4bb42.

### Bulk insertion from the trigger-account promotion

On base 99aceaaa76 with the L1Map change 59acb350b5, the lookup still
promotes at 0x2db1ded. The call at 0x23a8bc8 now connects to six
complete library FDEs in the same six-unit build. Keep the default
build separate. These are dependencies of an assets path, with no new
registry credit. The table excludes the shared cursor at 0x2442070.

| ELF VA range | Incoming call | Raw equal | RELA fields | LSDA prefix bytes |
| --- | --- | ---: | ---: | ---: |
| 0x1d38ed0..0x1d394b4 | 0x23a8bc8 | 1421/1508 | 22 | 69 |
| 0x2669800..0x2669ac7 | 0x1d3907f | 703/711 | 2 | 0 |
| 0x1cba190..0x1cba53b | 0x1d393bb | 875/939 | 16 | 0 |
| 0x1c569e0..0x1c56a8b | 0x1d39480, 0x1d39495 | 164/171 | 2 | 0 |
| 0x1c5d2c0..0x1c5d3a4 | 0x1d3932a, 0x1d3949f | 206/228 | 6 | 26 |
| 0x1c59520..0x1c595db | 0x1c5d391 | 180/187 | 2 | 0 |

The object identifies bulk_push, DedupSortedIter::next, bulk_steal_left
and three drop specializations. The last three and the deduplicator
share the exact same dying_next symbol. The explicit six-unit link
option in check.sh changes the deduplicator extent from 1432 to 711.
Removing that option reproduces the unequal extent. No alignment
credit for the longer build. The flag is a probe choice. Original
optimization settings remain unknown. The new test reverses input
order and repeats each key in turn with a different nested value,
including lengths 11/12, 20/21 and 63/64/65. Last-value retention is
a model check. Duplicate compact account keys need not be reachable.

The 3549/3744 raw-equal bytes become 3744/3744 after the 50 checked
fields. The checker rejects 3744 bit mutations, 50 displaced bindings
and six truncations, and compares linked CFI and the LSDA prefixes.
In trees.json the bindings also record six assertion strings and
seven 24-byte Rust locations. Each location has one absolute object
relocation at offset zero and a target RELATIVE pointing to 0x4344f8.
The same 91-byte rustc path ends in collections/btree/node.rs.
The line and column bytes agree. GLOB_DAT resolves 0x64df508 and
0x64df568 to memcpy and memmove. No implementation identity is inferred
from those imports. Remaining gaps include 0x2825bf0 from 0x1c5d2ce,
the collector at 0x2364270, the signal extent, and complete data and
exception metadata. No component gate change.

Use the two check.sh commands above. For the focused inspection run

```sh
for a in 1d38ed0 2669800 1cba190 1c569e0 1c5d2c0 1c59520; do
    objdump -d -Mintel --start-address=0x$a --stop-address=$((0x$a+2500)) artifacts/node/115/hl-node | awk '/int3/{exit} /call |jmp .*#|rip\+/{print}'
done
readelf -rW artifacts/node/115/hl-node | grep -E '^0*(64df(730|508|568|830)|641f(a70|ae8|b00|bf0|bc0|bd8|b48)) '
```
