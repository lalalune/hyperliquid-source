# RE-005 #3917 bridge withdrawal history and validator weights

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 0a80b460908e03aacdc7aa84b500eda059bf618a.

## Reproduce

From checkout root run
`bash research/work-items/RE-005-node115-bridge-request-abi-layout/withdrawal-history-rollup/run.sh`.
The log records both streams with checkout prefixes and trailing spaces
removed. Versions, flags, source and lock hashes appear in the script
and log. Only independent synthetic Rust runs.

## Evidence

Change types: non-ui
Test results: 19 tests in each profile. 2,205 fixtures including 945 wrapped rings and 1,053 saturation cases each matched 24,255 bytes at opt 0, opt 3 and in both fat LTO builds.
Proof of change: src/node115-bridge-request-abi/src/stake.rs and lib.rs now drive apply_paired from an epoch and nested history. Previously callers supplied reduced weights. The sibling withdrawal-active-quorum replay also passed 11,264 cases per optimization level.
Runtime logs: [offline.log](offline.log)

Following RE-008-node115-staking-governance-and-requirements, the
bridge paths at ELF VAs 0x368afc0 and 0x36c8032 share the same
0x4551810 ring lookup. The snapshot projection at 0x36c8159 calls
0x3bcb550, which calls 0x3dd9480. The first and subsequent 104-byte
rows use 0x3dd95e1 and 0x3dd9897 to reduce the nested collection at
+32. The first output pairs the 32-byte key with RAX at +32. See
the sibling active quorum packet for the subsequent checked folds.

At 0x4351e40 ring entries supply +24 in a 32-byte stride. The tree
path calls 0x37c4430, returning a 20-byte-stride key and a separate
value pointer in RDX. Both carry paths select all ones. The oracle
clamps arbitrary precision per-validator sums before checking the
aggregate limit. This distinguishes one overflowing validator and
a zero peer from the same validator with a one-unit peer. The probe
also uses an absent epoch, a present empty epoch, a high-bit epoch,
unknown keys and zero weights. Four carry inversions were rejected.

## Comparison and limits

Both linked withdrawal_stake bodies agree. Full FDE 0x4351de0..0x4351f56
is unmatched, 346 compiler versus 374 target bytes. The compiler uses
one conditional move for saturation and omits a value pointer test.
The first unequal instruction is the dispatch jump. JSON lines supply
the complete negative comparison and a separate 67-byte raw-equal prefix
through the iterator tag compare, with zero offsets and no masks. A tag
mutation fails comparison. Controller may review the prefix as shared
staking logic reached by bridge. Count once only. The tree dependency
at 0x37c4430 already has a rust-alloc record. Its linked placement,
panic data and call identity are outside the prefix.

Epoch and validator lookups are logical. Stable history permits reuse
of one reduction across both checks. Empty secondary collection and
stable pair are assumed. No captured execution, full tracker identity
or gate requested. Next trace initialization of the secondary collection
on the vacant pair path and confirm when the invariant holds.
