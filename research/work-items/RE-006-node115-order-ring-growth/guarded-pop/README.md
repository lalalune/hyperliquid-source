# RE-006 #3915 orderbook — guarded ring pop to the map call

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `2cf2080ba744ff67215e650b34be837da79db7bc`. Independent Rust in
`src/node115-order-ring-growth/{lib,consume}.rs`, existing Cargo.lock.

## Reproduce

From repo root run
`bash research/work-items/RE-006-node115-order-ring-growth/guarded-pop/run.sh`.
Use normal Python assertions. offline.log gives versions, hashes, raw hex and
results. Only offline analysis and reconstructed code run. The earlier
book-level-ring-consume verifier requires Capstone 5.0.6 and refused installed
5.0.7. replay.py instead decodes from the authenticated ELF FDE start with
5.0.7 and compares all 83 retained rows including bytes and operands.

## Evidence and implementation

Direct calls at ELF VAs 0x5911929 and 0x5911bc9 precede append in both
owners. Within FDE [0x518e690,0x518f039), the first evaluation enters
0x518e87d with nonzero count. Retries enter 0x518e870. Through 0x518e9d7
the 32-byte stride selects +16/+20/+24 for comparison, saving +0..11 for
the call at 0x518e9c8 to 0x4de02d0 with level+0x50. Below threshold returns.
Equality advances +0x40 modulo capacity and decrements +0x48 before the call.
The Rust boundary returns its key. RAX != 1 loops in the target.

Previously append had no paired Rust consumer. projected_value reduces the
signed high 19 bits to prior year y and bits 4..12 to ordinal. Adding 400 to
y adds 146097 days, cancelled by the target correction. Integer floor division
therefore works directly for negative y. replay.py checks every year against
the signed-shift and multiplier path including exact negative cycles. With
|y| <= 262145 the day magnitude stays below 97 million and the scaled result
below 8.4e15 in magnitude, even for maximal trailing words. Arithmetic fits
i64 before the signed zero clamp. The third-word quotient follows
RE-006-node115-book-ring-threshold-arithmetic. Offset addition saturates.

## Results and limits

All 524288 year reductions and 12288 optimized Rust cases passed against
a static arithmetic and branch model, including 981 nonempty carry cases
and 1631 wraps. Perturbed expected head and projection failed. Eight tests
include append through growth into FIFO consumption and local invalid-state
rejection. Native malformed descriptors, calendar validity, field units,
stack operand construction, map effects and the rest of the FDE remain open.
No runtime comparison, compiler identity, masks, registration or gate claimed.
Next connect the two stack operands to the incoming context and binary64.
