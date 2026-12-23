# RE-006 #3915 — registration cache through the next insert

Orderbook on Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base dc0b4107c485b68c16c585381098f3846ab2c6a4. Independent Rust in
src/node115-order-ring-growth/cache.rs with existing Cargo.lock.

## Reproduce

From repository root run
`bash research/work-items/RE-006-node115-order-ring-growth/register-cache/run.sh`
with Python assertions enabled. offline.log records compiler, evaluator
and source hashes, FDEs, ELF VAs, raw bytes, fixture hash and results.
Checkout path and transient process ID redacted. Static offline only.

## Evidence

The owners at 0x5911890 and 0x5911b30 compare the entire dword at
order +0xd8 with one. For other kinds the 0x110-byte copy goes to
0x58df360 or 0x58df790 with zero on the stack. The instruction at
owner+0x14a reads one byte of the level **after** that call. A nonzero
byte bypasses both writes. At 0x59119e5 and 0x5911c85 the bytes
49 c7 46 20 01 00 00 00 store one as a qword, followed by the RAX
store at level +0x28. Both paths preserve RAX. See successor-input
for the subsequent kind-one empty-range fallback.

## Implementation and comparison

Previously the crate consumed an existing cache. register now dispatches
the untracked arm and exposes a private order copy and mutable level to
a callback. None leaves kind one for the tracked path. The initial
byte-store candidate failed on post-call tag 0x100, preserving 0x101
where the target wrote 1. byte-store-negative.log retains that mismatch.
The corrected qword store passes the same fixture digest. The replay also
injects the original wrong high byte into the expected output.

Each static pair transfers both cache words into a fresh kind-one frame.
Maintenance supplies an empty flat map. The first shared insert stub
writes independent tag and payload values and destroys its order copy.
The evaluator checks original order preservation and unchanged ring rows.
Rust compares the copy, carry, return, all 48 cache and ring descriptor
bytes and both subsequent insert arguments. Noncanonical tags distinguish
access widths only. They imply no reachable chain state.

## Results and limitations

18 tests, 1,920 pairs across both owners and eight corruption controls
passed. Two optimized archives agree. No compiled owner comparison,
normalization, registration or gate requested. The callback models only
the observed interface. Key and level lookup, maintenance, copy routine,
shared insert internals, tracker and unwinding remain outside this check.
Next trace the two stack words through the shared insert callees.
