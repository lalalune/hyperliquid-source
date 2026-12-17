# RE-008 #3926 — interrupted retained parents

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b8d96e4ef5764f0a0834b659d28eef80fe2c0032. Independent MIT Rust.

## Reproduce

From root run
`bash research/work-items/RE-008-node115-block-certificate-caller/parent-unwind/check.sh`.
See [offline.log](offline.log) for tools, input hashes, seven complete ELF VA
FDEs, raw LSDA call sites, debug and optimized tests and prior replay.
Only local Rust and static readers run. To reproduce [before.log](before.log)
use tests/parent_unwind.rs with base src/node115-certificate-caller and
`cargo test --offline --locked --manifest-path src/node115-certificate-caller/Cargo.toml --test parent_unwind`.

## Evidence

The block-release packet verified normal calls. Four exception tables
extend that path. Each row here gives interrupted call, landing PC,
remaining field and cleanup callee in hex.

| Call | Pad | Field | Callee |
|---|---|---|---|
| 5a4c446 | 5a4c4a3 | timeout +68 | 5a44710 |
| 5a4fcc2 | 5a4fdeb | optional QC +90 | 5a54600 |
| 5a59e1f | 5a59eeb | proof QC +178 | 5a4c300 |
| 5a8d7e4 | 5a8d826 | proof +188 | 5a59df0 |
| 5a8d7f0 | 5a8d821 | weak +8 | inline |

The optional helper skips 0x8000000000000001. Its tree arm and the proof
QC use 51dda90, the timeout tree uses 524e570. Action 1 covers secondary
failure in each cleanup. Flipping the first pad bit failed all four checks.

## Results and limits

retained.rs formerly lost the proof on interruption at offset 56. Nested
drop guards now visit later fields exactly once during unwind. Each profile
passed 27 tests including 3,264 injected tree interruptions checking order,
unwind state and payload across both parent layouts, optional fields and
mixed storage. Prior 1,596 envelope and 90 map comparisons still pass.
The injections model propagation at tree boundaries, without claiming
valid data triggers a panic. An allocator probe using rustc -O and thin LTO
gave unequal Parent/Timeout/proof extents (411/262/267 vs 443/272/283).
No byte claim, mask, registration or gate. Internal tree failures, double
panic and allocator failure excluded. Next connect the weak decrement and
attachment list on this same unwind.
