# RE-005 #3929 · Which 96-byte maps share a tree builder?

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference bf7b68e049 with the [peer chain](../RE-005-node115-serialization-peer-chain/)
packet. Static comparison only. No new windows, ownership or gate changes.

## Evidence

The [greeting](../RE-005-node115-serialization-greeting-maps/),
[paired map](../RE-005-node115-serialization-paired-maps/) and
[QC](../RE-005-node115-serialization-qc-outlined-votes/) packets identify
three callers. Each build starts with the corresponding compiled map
decoder and follows its own compiler references. Addresses are ELF VAs.
The 453-byte decoders have identical unplaced code. Their nine fields
select three distinct combinations of readers and collectors.

| Target | Greeting | Paired | QC |
| --- | --- | --- | --- |
| Caller instruction | 0x27393d7 | 0x5ad0b91 | 0x5968e97 |
| Map | 0x2dd25f0 | 0x4de6040 | 0x4de6470 |
| Row pointer | 0x2455370 | 0x542bfd0 | 0x5820e50 |
| 687-byte vector | 0x232be90 | 0x5826110 | 0x5825e60 |
| Length | 0x2cd7ac0 | 0x5821250 | 0x5821250 |
| Growth slot | 0x64e4fd8 | 0x64e4fd8 | 0x64e5010 |
| Growth function | 0x43bbdb0 | 0x43bbdb0 | 0x5962150 |
| Key deduplication | 0x2318520 | 0x5b2d7c0 | 0x5b2d7c0 |
| 402-byte tree collector | 0x23b6cc0 | 0x51599d0 | 0x515d480 |
| Vec from iterator | 0x22c8f60 | 0x5ad68f0 | 0x5ad68f0 |
| 3,287-byte bulk push | 0x1ce3230 | 0x4cc7770 | 0x4cc7770 |
| Shrink and guard | 0x24d0960, 0x2488950 | 0x5801ca0, 0x57be380 | 0x5801ca0, 0x57be380 |
| Map long sort slot | 0x64e8668 | 0x64e8668 | 0x64e88d8 |
| Collector long sort slot | 0x64e58d0 | 0x64e58d0 | 0x64e51b0 |

The upper collectors differ at the long sort reference even though they
reach the same bulk builder and insertion sort. Both bulk builders
reproduce 3,179 bytes outside 27 fields apiece. The paths include
seven literal or Location references each. The shorter path from
0x5962150 converges with reserve at 0x5963650. The other two growth
calls go through 0x43bbdb0 to 0x43bd550. The separate reserve edges
reach 0x231dc90 and 0x5963650. The 0x1ce3230 and 0x2318520 comparisons
also overlap ABCI ready-map work in f9bd03cab6. The new evidence here
is their connection to this decoder in the same compiler output.

### Boundaries and interpretation

At 0x232beb2 the length call precedes a tag check for 0x12. The
limited path multiplies by 96 at 0x232bed9 and checks the updated
count against the limit at 0x232beec. Loading the configured limit
before updating the count reproduces this order. At 0x232bf2c the
capacity bound is 0x2aaa, or 10,922 whole rows in one MiB. The next
row exceeds that initial capacity. The refund checks for 96 at
0x232bfea before the indirect call at 0x232c007. The compare at
0x2dd264b skips sorting for zero or one row. At 0x2dd2749 the long
sort begins at 21. The post-dedup comparison at 0x2dd266e keeps 64
rows on the deque path and selects the tree at 65. Symbol roles and
Rust types are inferences from these comparisons and the prior callers.

## Reproduce

From the checkout root on Linux x86-64 with the locked peer-entry
dependencies cached, Python 3.12.3, Capstone 5.0.7, GNU binutils 2.42
and rustc 1.95.0 (59807616e). No captured executable is run.

~~~sh
p=research/work-items/RE-005-node115-serialization-wide-maps
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/wide.py" >work/wide-maps.log
cmp "$p/offline.log" work/wide-maps.log
objdump -d -Mintel --start-address=0x232be90 --stop-address=0x232c13f artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2dd25f0 --stop-address=0x2dd27b5 artifacts/node/115/hl-node
~~~

[wide.py](wide.py) uses the peer-chain frozen offline allocator build
(tikv-jemallocator 0.6.0, four jobs). Each capture builds three
independent Rust harnesses with the addr20-u64 fork, upstream slow
path consumers, [claim.rs](claim.rs) and [consumer.rs](consumer.rs).
The latter makes both push and tree collection available upstream.
The flags are edition 2021, opt-level 3, overflow checks on, v0
mangling, ThinLTO, 16 codegen units for support and the caller, and
save-temps for the caller. Two additional builds test the unwind
hypothesis below. The script compares two fresh captures with each
other and the committed files. Use --write only to regenerate them.

[records.json](records.json) stores the three graphs separately,
including symbol names, target FDE index checks, ranges, instruction
bytes, full fields, data checks and frame programs. [bodies.bin](bodies.bin)
stores each original compiler section once per distinct start, with
offsets in the record. Negative sections are hex in the record.
[offline.log](offline.log) preserves the per-address comparison.
The 16, 16 and 15 observations cover 32 disjoint FDEs with 15 distinct
compiler body hashes. Three bodies are raw equal. Overall 16,115 of
16,865 bytes match raw and all 16,041 outside 206 four-byte compiler
fields match. Each PC32, PLT32 or GOTPCREL field must be zero in the
object and reach the specified destination in the ELF. The checks
include dynamic slots, three imported memory operations and scalar
jump table targets. Single-byte mutations, truncation, FDE range and
frame edits, jump table changes and seven swaps between equal source
bodies are rejected. No totals are additive with previous packets.

## Negative controls and open work

Thirty target extents in the ordinary builds pass the linked frame checks
(1,186 CFA bytes and 372 LSDA bytes). The two remaining readers
0x5826110 and 0x5825e60 have an extra five-byte LSDA entry for the
first 364 bytes with no landing pad. The default comparison must fail
for both. A separate compiler probe with RUSTC_BOOTSTRAP=bincode_fork
and the internal rustc_nounwind attribute on u64 decode preserves
the 687-byte reader code and gives the expected 126 CFA and 42 LSDA
bytes across those two readers. It also introduces panic_cannot_unwind
and produces 220 bytes for the 229-byte scalar at 0x5821250. This
rules out that build as a joint match. No general unwind guarantee
for reader implementations is assumed. The underflow Location records
in the three ordinary builds point to pair.rs or node.rs while the
ELF names z_forks/bincode-fork/src/de/decoder.rs at line 93 column 13.

The three row callbacks emit 509 bytes each, against 428, 702 and
463. The greeting long sort wrappers have the right length but
differ outside relocations. The other two builds emit 221 bytes
against 247. Next trace the 20-byte address and signature reads from
0x5820e50 and test the two sorting paths through 0x4f39140 and
0x4f3ab90. External allocator and panic bodies, runtime import
bindings, linked placement, whole unwind sections and integrated
component identity remain open.
