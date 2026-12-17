# RE-005 #3917 bridge withdrawal quorum on a resolved snapshot

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 1e03791c30496226a9a58090f1560ef4113fa4e6.

## Reproduce

Run `bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-active-quorum/run.sh`
at repository root. The log combines streams with checkout prefixes and
trailing spaces removed. Versions, flags, lock and Rust input hashes are
in the script and log. Only synthetic Rust runs.

## Evidence

Change types: non-ui
Test results: 19 tests in each Cargo profile. 11,264 independent fixtures matched at opt 0 and 3 including 248 crossings. Six inverted conditions rejected.
Proof of change: src/node115-bridge-request-abi/src/quorum.rs and lib.rs replace two supplied predicates for the active snapshot path. The probe drives prepare_withdrawal through selection, mutation and return stores.
Runtime logs: [offline.log](offline.log)

ELF VA 0x368ad79 loads the history word at +88, staged at 0x368aee8
for lookup. A miss drops 0x9b at 0x368add0. Both threshold calls
at 0x368b435 and 0x368b490 use that same history. The helper loads
+88 at 0x3686e68 and calls 0x36c7f70 after collection via 0x451e6e0.
The first ring row at 0x3daad3b advances by 104 and loads the leading
32 bytes. Unique signer keys are assumed for both representations.
On success the secondary iterator must be empty or 0x3686f72
branches to UD2. The model covers only normal empty-secondary returns.

Following RE-008-digest-quorum-votes-115, the selected weight loop
skips misses at 0x435165d and 0x4351667. Selected and total carry
branches return failure. At 0x422e243..0x422e261 the doubled total
is compared to the full triple product by low compare and high borrow.
The independent oracle follows the limb borrow. Rust compares u128
products. Tests vary absent history, unknown and zero-weight voters,
exact ties, overflow, previously selected pairs, replacement,
promotion and demotion. A missing epoch maps to the internal
SignerMissing outcome with no mutation and normal wrapper tag.

## Limits

Active weights are already projected. History traversal, secondary
violations, diagnostic side effects, unwind, allocation and full
collector equivalence remain open. No byte registration, masks or gate.
Next connect the 0x3bcb550 projection to these weights.
