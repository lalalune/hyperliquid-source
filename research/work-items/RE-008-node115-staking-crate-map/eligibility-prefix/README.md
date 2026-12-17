# RE-008 #3928 | Which ranked owners enter the staking snapshot?

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5846d1363efb641fab664d4fbbfcae4965744efe. Independent Rust in
src/node115-staking/src/snapshot.rs, tests/eligibility.rs. Previously the
caller had to supply a finished SelectedOwners map.

## Reproduce

From the root run
`bash research/work-items/RE-008-node115-staking-crate-map/eligibility-prefix/replay.sh`.
offline.log records versions, source and lock hashes, ELF section coordinates,
FDEs and Intel disassembly. Only local Rust and test programs run.

## Evidence

ELF VAs, file offset VA minus 0x1000 in .text. At 0x4224d03 the flag starts
clear. A zero byte at input +0 selects unlimited, else +8 supplies the count.
0x4224d7a passes that count at iterator +0x38 to 0x3bcc5b0, which forwards
64 bytes and calls 0x3d5d540 at 0x3bcc5e7. Complete FDE ends at 0x3d5daa8.
Rows advance by 32 bytes with a 20-byte owner and +24 weight.

Observed tree profile hit at 0x3d5d6c9 reaches the protected search. The
other layout tests the result of 0x4554cb0 at 0x3d5d70a. No profile flag
is read. Protected hit or zero +0x308 skips the nested +0xf0 lookup.
Outer and inner lookups use the same key. The tree value at +8 with stride
24 and ring row at +24 with stride 48 converge on the unsigned compare
at 0x3d5d8bb. Below threshold skips. Only emitted rows decrement the
budget at 0x3d5d91e. Only positive emitted weights set the caller flag.
The map names follow delegation.rs and validator_lifecycle.rs. The Rust
view uses live profile membership and the diagonal delegation amount.
For unique owner keys the previous all-zero scan recovers the flag.

## Implementation and comparison

Change types: non-ui
Test results: replay.sh passed 81 crate tests and 12 focused Python tests (four Rust cases rerun).
Proof of change: 128000 release Rust results agreed with check.py using pinned branch destinations, all three profile and protection bits, absent and boundary amounts, four thresholds and four limits. The integration test exercises zero fallback and signer projection. All 14 instruction changes rejected.
Runtime logs: offline.log contains raw offline results. Initial make verify passed. make catalogue-check reported stale README.md on base.

## Results and limitations

Logical lookup results only. No physical tree/ring, unwind, malformed map,
ranking or compiled identity claim. No masks or registration requested.
Next resolve the ranking key and stake field before this filter.
