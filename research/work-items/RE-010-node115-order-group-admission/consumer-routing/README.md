# RE-006 #3915 · First-asset routing and error vector ownership

Component orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 8feaaa3753a7f7107fb60f432ebcd3284c22a980.

## Evidence

Change types: non-ui

Proof of change: Preparation previously began inside 0x59316a0. The new
Book::route in src/node115-order-group-admission/src/conversion/consumer.rs
takes the full slice, two independent scratch images, the outer state flag
and the existing heap tracer. It hands a prepared prefix to the next stage,
retains live descriptors for the spot call or produces one owned failure.

Observed ELF VAs (text file offset VA minus 4096). Within the
0x55650b0..0x55687d3 FDE, length zero wins at 0x55650d0. Otherwise the
first row's u32 at +32 passes two unsigned tests. Adding 0xfffe5250
modulo 2^32 then comparing below 0xfffe7960 excludes [10000,110000).
The other comparison excludes IDs at or above 100000000. The conjunction
selects 0x59316a0 at 0x5565181, with the entire 88-byte descriptor and
20-byte identity copied. The alternate path reads state +0x4e1c, beyond
the activation snapshot's extent. Zero reaches 0x5932490 at 0x556567a.

Empty and disabled paths write 0x6e and 0x108 respectively, allocate
112 bytes, copy seven lanes and return words [1,pointer,1]. Only then
do 0x556552d and 0x5565553 release nonempty allocations using capacities
times 56 and 32. NEG overflow skips absent shares. After a failed
precheck, 0x59319a5 and 0x59322cd instead release these buffers before
0x55655d3 allocates the item. A null return in either order reaches
0x141e251 with (16,112). The source stops before unwinding. Valid vector
descriptors, matching row slice and initialized scratch are premises.

Test results: From repository root run
`bash research/work-items/RE-010-node115-order-group-admission/consumer-routing/check.sh`.
Both profiles passed 23 tests and 1236 comparisons each. The existing
offline instruction model interprets selected paths starting at 0x55650b0
with synthetic memory. Allocator hooks use RELATIVE bindings printed
in the log. The comparison includes all returned descriptor and item
bytes, allocation order, pointer words and sizes. 54 empty, 288 disabled
and 432 priority errors returned. 258 allocations failed. 192 spot calls
stop before entry after argument checks. 12 successes stop at 0x5565196
and compare the slot and one or two prepared rows. For those successes
only, 0x517b760 and 0x5962af0 are modeled with the known good asset and
first growth from batch-slot and prepared-storage. The Rust side uses
actual reconstructed conversion. Changing a boundary input across the
partition changes 216 results. Swapping the first two heap events is
detected in 756 results.

Runtime logs: offline.log retains toolchain, source hashes, FDEs, target
bytes, synthetic corpus and result digests. No captured execution or
full caller codegen comparison. No new window or gate proposed. Enabled
spot preparation and post-success book mutation remain open. Next follow
0x5932490 through the first spot row and its rejection cleanup.
