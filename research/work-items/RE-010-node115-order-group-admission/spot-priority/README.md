# RE-006 #3915 · Spot priority before first conversion

Orderbook, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 97eb8f1de7c3d89526f8855ebcf49f786189ffbc.

## Evidence

Change types: non-ui

Proof of change: Book::route stopped at the enabled spot call. Independent
Book::start_group in src/node115-order-group-admission/src/conversion/consumer.rs
continues to the first conversion, end marker or owned rejection.

Observed ELF VAs (text offset VA minus 4096). The call at 0x556567a enters
0x5932490. Mode 3 selects the upper dword at input +84. Other modes zero
the bid. At 0x5932528 the full span (length times 56) and state +0x43c8
snapshot reach 0x3bf0630 before 0x5932619 checks side byte 54 against 2.
Success reuses the same 112 bytes at rsp+112 for 0x517c040, with separate
56 and 20 byte copies. Failure at 0x5932711 propagates every byte and
releases the rows and positive capacity shares before 0x55659c0 requests
112 bytes. Inferred names follow priority-slot and consumer-routing.

Test results: From repository root run
`bash research/work-items/RE-010-node115-order-group-admission/spot-priority/check.sh`.
Rust 1.95.0, locked offline debug and release, 23 tests and 1350 cases
per profile. The prior instruction model follows selected paths from
0x55650b0 with synthetic allocation hooks. Comparing full returned
descriptors, items, heap events and conversion arguments gave 522
conversion calls, 261 stops, 378 owned errors and 189 cold exits.
Changing side 2 to zero altered 261 results. Priority errors still win
over this mutation. An initial fixture mismatch at delay +8 was the
model's A5 fill versus zero Rust config. Both now supply 64 explicit zeros.

Runtime logs: offline.log contains FDEs, digest checks, raw instructions,
tool versions and input/output hashes. No captured execution, comparison
mask, full body match or gate proposed. Valid descriptors are assumed.
Stops precede end cleanup or row conversion. Next resolve the first spot
asset at 0x517c09e and follow its failure through both callers.
