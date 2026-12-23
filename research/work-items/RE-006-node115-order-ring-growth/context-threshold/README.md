# RE-006 #3915 — level inputs to ring consumption

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `669beb6a10e56b158f2a42e7950f4af8138915ea`. Independent Rust in
`src/node115-order-ring-growth/consume.rs`, existing lockfile.

## Reproduce

From repository root run
`bash research/work-items/RE-006-node115-order-ring-growth/context-threshold/run.sh`.
Normal Python assertions, binary64 nearest-even, masked FP exceptions. See
offline.log for exact tool versions, hashes, raw bytes and offline results.
Only reconstructed code runs. The log omits the checkout prefix.

## Evidence

The earlier book-ring-threshold-operands packet left the float truth table
open. The log decodes from the FDE starts including both append caller xrefs.
In ELF VA 0x518e690..0x518e870 the nonempty ring branch converts RSI's three
words into stack +16 using the same signed cycle correction and nonnegative
projection proved in ../guarded-pop. XMM0 times 1000 goes through slot
0x64e1890 (RELATIVE to 0x63efe40). The entire 113-byte helper adds the
signed predecessor of one half then clears fraction bits below the integer
place, retaining the sign alone below one. For positive finite inputs the
unsigned Rust cast supplies that truncation. Negative values become zero.
The clamp at 2^64, two signed conversions split at 2^63 and strict comparison
above 2^64-2048 saturate to u64::MAX. The final magnitude test overrides
NaNs and infinities to zero, including multiplication overflow. Adding the
bias cannot overflow a finite scaled value. These results feed stack +8.

## Results and limitations

Previously pop_ready required prepared operands. Threshold::pop connects
both inputs to that transition. Nine tests passed and all 16582 optimized
Rust pairs matched a separate static exponent-mask and conversion model,
including every signed exponent field. Replacing the bias with 0.5 changed
nine results. No target execution, FP status flags, compiled identity,
normalization, window registration or gate claimed. Next resolve the cached
slab chain before the ring test.
