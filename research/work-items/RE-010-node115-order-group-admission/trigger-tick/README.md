# RE-006 #3915 · Orderbook trigger basis at the notional cap

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8e61eca65338e20cd02d394c91b0104720e8c65f.

## Evidence

Change types: non-ui

Proof of change: Converted::validate_market_prices in
src/node115-order-group-admission/src/conversion.rs binds the formerly
synthetic adjustment to the scaled row. The old callback path remains for
price-sequence replay. No dependencies changed. See adjacent price-sequence
and notional-images for the grid and rejection contracts.

ELF VAs, text offsets VA minus 4096, constants at file offset VA.
0x517b77f reads side +53, inverted at 0x517bb8a. With nonzero lots
and flag bit zero set at 0x517bd3c, 0x517bd5d calls 0x5a00e70 with
0.1 from 0x4593e0. The unsigned max at 0x517bd79 retains the limit
as a floor. The helper flips the fraction sign for nonzero direction,
adds one, multiplies by the trigger, then calls via 0x64e1890.
RELATIVE resolves to 0x63efe40 which adds a signed predecessor of
one half and clears fractional bits. The positive caller domain
(1..10^15) avoids nonfinite, saturating cast and multiplication overflow.
0x5a00f53 selects the divisor using the shifted integer, bounded by
10^(6-decimals). At 0x5a00f78..0x5a00f95 increment depends on direction
alone. Therefore 200000 on the subtracting side yields 180010 at
zero decimals even though 180000 is aligned.

## Reproduce and results

Test results: From repo root on Linux x86-64 run
`bash research/work-items/RE-010-node115-order-group-admission/trigger-tick/check.sh`.
Runtime logs: offline.log records rustc, Capstone, readelf FDEs and relocation,
raw disassembly, lock and Rust hashes, 20 tests and 12608 full helper
images per debug/release profile, clippy clean. Static replay reads the
ladder, cap powers, fraction and bias from #115. Single lot, both flags
and sides, seven precisions, equal and one-below caps. Mutations changing
side, truncating, using the earlier tick or ordinary ceiling disagree in
3124, 484, 82 and 742 cases respectively. Only reconstructed Rust runs.

No mask or new compiler window. The helper already has an assets comparison
(node115-i3908-b1-assets-5a00e70). Valid same-market metadata assumed.
No account lookup or full gate claimed. Next connect lookup through final
conversion and verify scratch reuse across rejection paths.
