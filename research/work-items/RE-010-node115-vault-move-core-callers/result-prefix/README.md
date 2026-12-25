# RE-010 vaults — move result stores at 0x44ae810

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Static observation
and independent Rust reconstruction of a caller-visible prefix.

## Reproduce

From the repository root run
`bash research/work-items/RE-010-node115-vault-move-core-callers/result-prefix/replay.sh`.
See offline.txt for tool versions, input hashes, raw selected instructions,
fixture distribution, normal test and expected failing mutation. Only Rust
tests execute. The mutation uses a disposable crate copy under work/.

## Evidence

The enclosing packet maps callers through RELATIVE slot 0x64e7bb0. The
replay checks this slot and FDE [0x44ae810,0x44af2e1) in ELF VAs. Full
control flow is retained in RE-001-node115-vault-entry-guards/44ae810.objdump.txt.
RDI is saved at stack +8 after the two early identity gates. The vault
pointer at context +0x8c goes to stack +0x68. At 0x44aefc6 the success
tail recovers this pointer and copies 16+4 bytes to result +16. Signed
R13 converts to double then divides by 1e6 at 0x4599a0. The head is
0x8000000000000019 minus 0x15 and the double goes at +8.
Rejection sites 0x44ae863, 0x44ae8a7, 0x44aec34, 0x44aef2a,
0x44af050 and 0x44af12e write a word at +16 and share or inline the
failure head store. The 0x34 at 0x44aec18 is stack-local. The returned
reason is 0x2d. Normal returns converge at 0x44aeffe.

## Implementation and comparison

Previously src/vaults/src/deposit.rs exposed only typed outcomes.
MoveOutcome::write_result_prefix now applies the observed final stores
to disjoint caller storage. No surrounding object size or ABI is inferred.
The two panic variants signal no return and leave adapter storage alone.
This is an adapter convention, not an unwind memory claim.

src/vaults/tests/deposit_move_core_115.rs checks all 36 bytes with two
complementary fills against the existing target-grounded TSV fields and
the static store offsets above. 400/400 comparisons passed across 64
successes, 125 rejects and 11 modeled panics. A mutation zeroing the
inactive qword failed as expected. No new target execution, normalized
comparison, compiler match, two-build claim, helper closure, registration
or progress gate. Next trace the caller's consumption of inactive payload
bytes and promotion to its outer result.
