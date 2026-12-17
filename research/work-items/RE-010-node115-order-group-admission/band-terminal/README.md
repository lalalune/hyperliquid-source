# RE-006 #3915 · Orderbook terminal conversion and band results

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 99abee8f9daec5bc9bd55fb23da3778468cb3313. Prior numerical
work in RE-004-order-band-gates-115 and RE-004-node115-order-band-source.
See adjacent price-sequence, notional-images, activation-result and
conversion-success-stores for earlier field and buffer proofs.

## Evidence

Change types: non-ui

Proof of change: Previously the consumer had separate price, activation
and success projections. Converted::finish_prices in
src/node115-order-group-admission/src/conversion.rs now passes through
earlier failure, checks activation, applies exemption and the numerical
band, then returns the complete selected image. Independent Rust.
The driver links EXEMPT_KEYS from node115-spot-price-band and checks
all 160 bytes against constant pairs recovered via RIP displacements.
The production method takes these rows explicitly. No Cargo graph change.

ELF VAs with text file offsets VA minus 4096. In 0x517b760,
0x517bee0..0x517bf14 loads distance from state +0x4d90, user from
stack +88, price from +40 and reference from +56. The +32 and +24
arguments are unused by the callee. RDI receives the reused +96 slot.
Two RELATIVE entries resolve 0x517bf0e via 0x64e6a88 to 0x4488300
and 0x448831b via 0x64e5ae8 to 0x421a520. Both helper FDEs are
decoded completely. The latter tests eight 16+4 byte pairs with
byte equality and mask reduction. Otherwise the caller converts
unsigned words to binary64 and divides price by reference before
adding -1. Absolute deviation strictly below distance passes. For
distance below one and positive deviation the second comparison
also accepts equality at 1/(1-distance)-1. Business names inferred.

Failure at 0x44883cf writes 0x63 and distance times 100 at +8.
0x517bf81 copies all seven 16-byte blocks including residual client
bytes. Success at 0x448838b leads to 0x517bf1d and sparse destination
stores instead. The replay starts at raw scaling with a successful
synthetic lookup and exercises both references, zero reference, quiet
NaN, adjacent threshold values, exemptions and each one-byte near miss.

Test results: Run from repository root
`bash research/work-items/RE-010-node115-order-group-admission/band-terminal/check.sh`.
19 tests per profile, Clippy and 8232 static cases per profile.
921984 output bytes equal, 2799 successes and 2646 activation,
1779 band and 1008 notional failures. Eight mutants detected.

Runtime logs: [offline.log](offline.log) includes tools, raw bytes,
relocations, hashes, controls and comparisons. [initial.log](initial.log)
preserves the initial oracle failure at case 253. It assumed a maximum
mark could proceed with two lots. The earlier 0x6d upper-product
check applies first. The overflow mutant reproduces the omission.
No production change was needed for that discrepancy.

Only reconstructed code executed. Assumes initialized buffers, correct
state and key rows, default binary64 rounding and masked exceptions.
No compiled match, masks, registry or gate proposed. Account lookup,
native container layout and adjustment are outside scope. Next trace
0x5a00e70 to replace the trigger adjustment callback.
