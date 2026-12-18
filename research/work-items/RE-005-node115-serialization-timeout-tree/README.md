# RE-005 #3929 · Both long sorts under the lower timeout

Serialization and its Rust library callees. Static Linux x86-64 node
#115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference a1c518c4d8. No gate, ownership or byte registry change.

Can one build retain the lower header and 104-byte row decoder and reproduce
both long sorts, including the branch through tree construction?
The [certificate study](../RE-008-node115-certificate-long-sort/)
established stability on the vector path. Here the evidence is a
compiled comparison of both paths. The [QC comparison](../RE-005-node115-serialization-qc-sort-chain/)
addresses a different 96-byte specialization.

## Observations

Coordinates are ELF VAs. Field offsets are decimal relative to the
start of each function. At 0x2cdc370 the header 0x2cdc130..0x2cdc7d1
directly calls the timeout through field +577. The same compiled timeout
symbol supplies the root of both sort paths. The timeout at 0x2e3c6c0..0x2e3cb5f uses
insertion sort at 0x26ca5e0 for counts 2 through 20 (+1071). From
21 it selects the vector wrapper (+1090). After compaction at
0x2319ad0 it calls 0x23a49e0 at 0x2e3c888 when more than 64 rows
remain. That constructor references the same insertion sort at +304
and the tree wrapper slot at +344.

| Edge | Vector | Tree |
| --- | --- | --- |
| Wrapper slot | 0x64e88e0 | 0x64e5330 |
| driftsort_main | 0x4f3ada0 | 0x4f42f20 |
| +159 drift | 0x4fa2c00 | 0x4f8c880 |
| +407, +1328, +1421, +1945 quicksort slot | 0x64eb3a8 | 0x64eb2f8 |
| Stable quicksort | 0x4e71d90 | 0x4e694d0 |

Each quicksort references its own slot at +1162 and its own drift
at +1953. Both call 0x541ba50 at +65 and 0x4e68420 at +250. The pivot
has fixed recursive calls at +58, +80 and +106. Its two RIP-relative
fields bind memcmp. Both quicksorts reference 0x91885c, 0x649db48 and
0x649db60 for the panic literal and Locations. The comparison checks
data contents and slot resolutions, including the four distinct
R_X86_64_RELATIVE dispatch slots above.

At 0x23a49e0 the +23 field calls 0x22c7c30. Following its +271 reserve
call to 0x231e050 gives 0x231dc90 at +96. The constructor's +198 call
to 0x1d1a460 matches a 3,388-byte bulk builder with 27 references,
including seven PC-relative data references.

## Independent compilation

[branch.py](branch.py) first replays the ordinary Rust lower
[header build](../RE-005-node115-serialization-header-certs/).
It retains the timed sort and append consumers in support, removes
the separate QC sort consumer and retains a second collect consumer
in trees.rs. This tests code placement. The original crate split,
type names, compile options and source layout remain unknown.
The independent Rust inputs and locked offline chrono and
tikv-jemallocator dependencies come from the header series.

Rust 1.95.0 (59807616e), edition 2021, opt-level 3, overflow checks on,
v0 symbols, embedded bitcode. The probe compiles support, trees and
the PIE node library with 4, 5 and 9 codegen units respectively,
then links with 4 units and ThinLTO. Static inspection uses saved
objects. No linked program or captured binary runs.

Reproduce from checkout root with Python 3.12 and Capstone 5.
Initial generation added --write. Standard replay repeats compilation
in fresh directories and requires identical records.

~~~sh
p=research/work-items/RE-005-node115-serialization-timeout-tree
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/branch.py" >work/timeout-tree.log
cmp "$p/offline.log" work/timeout-tree.log
python3 -m pytest -q tests/test_serialization_{timeout_inline_votes,tree_encoders,qc_inline_votes,qc_outlined_votes}_115.py
~~~

## Measurements and limits

[offline.log](offline.log) lists starts, exclusive ends, equal raw
bytes, size, equal fixed bytes and field counts. [records.json](records.json)
contains compiler bodies, target hashes, raw differences, FDE
addresses, references, unwind programs and failed candidates.
All 41 extents agree with FDE and frame-header boundaries. There
are 37 distinct compiler body hashes. The wrapper, drift and quicksort
pairs each share unplaced bytes. Swapping their destination lists must
fail. The two symbols for each of insertion sort, small sort and pivot
are checked separately and counted at one target address apiece.

Four bodies agree raw and 37 require relocation qualification.
Of 26,393 bytes, 25,424 agree raw and all 25,377 outside 254
zero four-byte PLT32,
GOTPCREL and PC32 fields agree. Each addend is -4 and each signed
operand must reach the stated destination. All 1,711 CFA and 360 LSDA
bytes pass the prior frame checks, including personality resolution
and terminal padding rules. The 28 retained certificate VAs
include the header and all its previously matched lower readers.
The 15-function timeout and sort traversal shares the timeout and
insertion sort with those 28. Its 13 additional VAs total 16,078 bytes.
The decoder.rs 93:13 coordinate remains a supplied probe input.
Controls reject a bit flip at each position, truncation, a changed
FDE range and changed CFA or LSDA bytes where present.

As a control, compiling node with 16 units gives 1,687 bytes for the caller at 0x2cdc130,
10 short, with different spills and cleanup blocks. Re-linking the
same libraries with -Cllvm-args=-max-phi-entries-increase-after-removing-empty-block=0
restores that header and retains the timeout. It changes the tree
constructor to 403 bytes versus 394 and the bulk builder to 3,372
versus 3,388. The nine-unit build above matches all three in the same link.

Four callees still fail in the nine-unit build. The QC reader at
0x2e3c2e0 now spans 984 bytes versus 985. The four-word reader at
0x2cd7d90 spans 543 versus 540. The 938-byte iterator at 0x2448aa0
and 849-byte tree destructor at 0x247e180 have 766 and 14 fixed
differences. The packet retains those candidates separately.

Other decoder branches, cleanup, allocator and panic bodies, imports,
unwind runtime and final ELF placement remain outside this comparison.
No vtable reference was identified here. Next try retaining a separate
QC comparator consumer to recover the long-sort slot at 0x64e88d8
without changing the timed sort or the nine-unit header.
