# RE-009 #3910 · Family quicksort destinations and failure data

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base dedbedd8f4c5276fc72298c30fd68616deea5e79. Static dependency study.

## Reproduce

From project root with work/index, Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, binutils 2.42 and rustc 1.95.0 on Linux x86-64.

~~~sh
set -eo pipefail
p=research/work-items/RE-009-node115-owned-db-open-budget/family-quicksort
for i in 1 2; do python3 "$p/replay.py" | diff - "$p/offline.log"; done
~~~

Build the independent pair-collector Rust rlib and allocator staticlib
at -O with overflow checks, bitcode and ThinLTO, then rebuild identical
sources using two codegen units instead of 64. No new Cargo dependencies.
Compare separately against RE-002-node115-rust-vendor-wave5-census
bodies.bin offset 298594 (rustc 1.95.0 core, RocksDB CGU, see census.json
and that packet for licensing and build provenance).

## Evidence

Change types: non-ui

Proof of change: sort-scratch stopped at the 1710 versus 2876 quicksort
extent difference. Two units remove the separate general small-sort
symbol and reproduce the target extent. This suggests inlining. The new
build still differs at 171 bytes within inclusive offsets 274 through
525. The 27 relocations now have explicit bindings from the Rust object.
For the separate census candidate only the pivot and following memcmp
fields move, from 346 and 449 to 354 and 457. Replay requires identical
relocation kinds, widths, addends and order. Transferring symbol roles
is an inference tested against every placed byte.

Runtime logs: offline.log contains object bytes, target FDE disassembly,
raw differences and placements. Use ELF VAs, subtract 0x1000 for text,
0x2000 for location structures and zero for strings and exception data.
The drift caller reaches 0x5c3fd30 through 0x64ec440. The same slot
recurs at 0x5c4012a. The fallback calls drift at 0x5c4038b. Two calls
at 0x5c403db and 0x5c403e6 select the same sort4 body. The pivot call
at 0x5c3fe91 targets 0x5c411d0.

The nine bytes at 0x944406 spell "mid > len". The records at 0x64c0ea0
and 0x64c0eb8 bind to quicksort.rs 77:31 and 71:23 via the same 95-byte
path at 0x440d59. Compare both RELATIVE bindings, all 48 record bytes,
the string bytes and the 20-byte LSDA at 0x3fdacc. Its cleanup entry
covers +2818 through +2828 and selects +2850, the copy-back landing
pad at 0x5c40852 before unwind resume.

## Implementation and comparison

Test results: Two replays agree. Each signed field uses destination or
slot minus field VA minus four. No masks. Every byte of the four matching
bodies and compared data was mutated separately and rejected. Swapping
in the other valid panic location or the outer sort slot also failed.

| Candidate | Raw equal | Placed equal |
| --- | ---: | ---: |
| Two-unit drift | 1845/1878 | 1878/1878 |
| Two-unit quicksort | 2628/2876 | 2705/2876 |
| Wave 5 quicksort | 2794/2876 | 2876/2876 |
| Independent 64-unit pivot | 310/328 | 328/328 |
| Two-unit sort4 | 447/449 | 449/449 |

## Results and limitations

The two-unit pivot is 300 versus 328 bytes. These alternatives do not
constitute one matched build. No duplicate text or gate requested.
Controller can review the two locations, message and LSDA for overlap.
Allocator, libc, panic implementations, PLT and full ELF remain open.
Next compare the pivot selection branches around offsets 274 to 525
under a build that preserves the out-of-line recursive pivot.

During this run make doctor passed. make verify passed artifact/import
checks then reported a packet digest mismatch for tools/gas_auction_price.py.
make catalogue-check reported stale research/catalogue/byte-coverage.json.
Neither path was changed here.
