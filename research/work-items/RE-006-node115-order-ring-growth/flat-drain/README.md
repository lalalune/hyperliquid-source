# RE-006 #3915 — flat level expiration after a ring pop

Orderbook, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base f92ff5744d20bf04eeaa0bde1e90b5199a996cc9. Independent Rust in
src/node115-order-ring-growth/{lib,prune}.rs using existing consume and
flat modules and Cargo.lock.

## Reproduce

From repository root with Python assertions enabled run
`bash research/work-items/RE-006-node115-order-ring-growth/flat-drain/run.sh`.
The sibling flat-search/run.sh also passes after integration. offline.log
includes versions, hashes, static ELF VA evidence, two optimized builds
and offline Rust results. Checkout prefix removed. No captured execution.

## Evidence

Previously the consumer handed back one key. Drain now follows the flat
loop after 0x518e99c advances the ring, with R13 and R14D from the saved
row. At 0x4de02e6 subtracting capacity from zero without overflow selects
the flat lookup. AL bit 0 set returns tag zero. Otherwise RDX selects a
24-byte row and +16 supplies the payload. At 0x4de03cc suffix length
greater than or equal to index selects prefix movement and advances head.
The other branch shifts the suffix. Both call 0x5817e50 and decrement
length, returning tag 1 even for a zero payload.

Only tag 1 at 0x518e9cd enters pruning. Flat capacity differs from R12
(1 << 63), bypassing conversion. A nonempty map prepares a zero variant
and index zero. JA at 0x518ebc4 stops pruning if query dword exceeds
front dword or, on equality, front qword exceeds query qword. Otherwise
0x4da8860 takes the flat branch at 0x4da8873. Index zero selects the
prefix arm with zero copies and head advance even for the final row.
Rust pop_front expresses that effect. The ignored 24-byte return is
outside the observable contract. Control returns to 0x518e9e0 and
eventually 0x518e870. These are selected paths in the listed caller FDEs.

## Implementation and comparison

Controller candidate for rust-alloc under orderbook, complete wrap_copy
FDE [0x5817e50,0x5818125), reached at 0x4de04fc and 0x4da8994.
Use work/order-flat-drain/1.raw after replay. One normalized-only body,
698/725 raw bytes equal. All 689 bytes outside nine four-byte GOTPCREL
fields match. Applying the object addend -4 and ELF memmove GOT slot
0x64df568 yields 725/725. No additional masks. See final JSON and
objdump records for offsets and hashes. Flipping one opcode bit or
one bit in each resolved field separately breaks equality. The dynamic
symbol is established, the runtime libc implementation remains open.

## Results and limitations

12 tests passed. The linear reference deletes through a hit in sorted
order and predicts physical head independently from segment lengths.
196608 cases cover every subset of twelve unsigned boundary keys, four
heads and twelve queries. 98304 misses, 68040 wrapped inputs. Advancing
on the opposite tie policy changes 8144 surviving heads. Pruning on a
miss changes 81924 maps. The unit test adds a wrapped multi-pop and an
invalid head. Synthetic valid, unique sorted maps only. No claim for
dead slots, caller byte identity, malformed native descriptors, exception
paths, tree state or full gates. Next trace tree deletion at 0x51d7c30
and conversion to flat below 32 entries.
