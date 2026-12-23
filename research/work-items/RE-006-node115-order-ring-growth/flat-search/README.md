# RE-006 #3915 — flat map lookup from level expiration

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9bc5029ef56800ff31ff5430dc24b1c6dc2b74cc. Independent Rust in
src/node115-order-ring-growth/{lib,flat}.rs with unchanged Cargo.lock.

## Reproduce

From repository root run
`bash research/work-items/RE-006-node115-order-ring-growth/flat-search/run.sh`.
Use normal Python assertions. offline.log records versions, source hashes,
offline tests and static comparison with checkout prefix removed. Only the
Rust reconstruction ran. The two rustc -O builds use the complete library.

## Evidence

ELF VA 0x518e9c8 calls 0x4de02d0 with the level map and popped key.
The flat route at 0x4de037b calls 0x57fa600, then tests AL bit zero
for a miss. RDX carries the logical index. RDI addresses capacity, storage,
head and length in consecutive qwords. RSI supplies the key. The wrapped
case compares against physical row zero first and returns the first
segment length immediately on equality. Both binary searches compare
unsigned query +8 against row +8, then row +0 against query +0 on ties.
The scale is 24. This identifies an ordering without assigning economic
meaning to the fields. Unique sorted keys are the supported domain.

## Implementation and comparison

Previously pop stopped before lookup. A preliminary chained Ordering::then
probe emitted 494 bytes. Eager comparisons with a destructured key reproduce
the entire 467-byte function. Controller candidate for orderbook review
[0x57fa600,0x57fa7d3), FDE and complete Rust locate symbol, one of one raw
equal, no masks, relocations, calls, external branches or RIP data.
Both hashes are 0ce8345329202311d4e9efb9701ac04fd1f8a66f1fe817703fd410a03c74be1f.
Use work/order-flat-search/1.raw after replay. This specializes alloc's
VecDeque with the recovered comparator. Confirm attribution before counting.

## Results and limitations

11 tests pass including a split and unsigned extremes. All 467 single-position
low-bit flips and truncation fail equality. No full caller, tree, unwind,
whole ELF or component gate claim. Next connect removal and prefix pruning
to the ready ring loop.
