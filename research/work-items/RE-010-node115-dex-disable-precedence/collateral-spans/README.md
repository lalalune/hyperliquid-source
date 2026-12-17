# RE-010 #3920 Supported collateral in the two-span creation path

dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference commit 92adab7137e5e3aedda9ec4b28552e28ba356520.

## Reproduce

At repository root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/collateral-spans/replay.sh`.
Only independent Rust runs on synthetic data. Tool versions, hashes, selected
ELF VA ranges, FDEs and both locked profiles appear in [offline.log](offline.log).

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log)

Proof of change: Previously CreationInputs needed an externally collected
slice. src/dex-registry now derives that slice for the tag 2 iterator.
Follow [the constructor](../creation-exchange/README.md) through R8 =
exchange +0x90. At 0x446a0c5 negation overflow selects a different path.
Otherwise +0x2e8, +0x2f0, +0x2f8 and +0x300 behave as capacity, storage
pointer, head and length. For nonempty valid rings the first span
ends at capacity or head plus length, whichever comes first. The second
starts at storage base with the residual count. Zero length yields two
empty spans. Shifts by four and the stores at 0x446a168 build two
pointer pairs after tag 2. Storage is caller-resolved in Rust.

The call at 0x446a1c4 reaches 0x3d71740 directly. Scan loops at
0x3d71800 and 0x3d71960 step by 16, rotate spans on exhaustion
and retain the first qword on byte +8 equal to zero. First hit
allocates four qwords. Later hits append in order with growth via
0x43bd910. At 0x446a1f0 the caller searches the resulting qwords for
the requested collateral. The test passes the result through
CreationInputs::from_exchange and after_registration_stake.

## Implementation and comparison

Test results: Base harness fails E0432. Debug and release each pass 28
tests and two doctests. Capstone reads displacements, stride and branch
targets from .text at VA minus 0x1000. The reference follows manually
traced split arithmetic with storage rebased to zero. For capacities
0 through 8, all canonical heads, lengths and binary flag patterns,
29693/29693 ordered vectors agree per build. Sorting offsets into physical
order breaks 6120 cases. Testing adjacent padding breaks 22556.
High-bit indices, duplicates, skipped rows and growth are included.

## Results and limitations

Malformed inputs return None as a Rust boundary. Allocation failures,
pointer provenance, exact capacity behavior and the sentinel representation
are open. No compiled comparison, normalization, registration or gate.
At the reference revision make verify passed and catalogue-check reported
stale research/catalogue/byte-coverage.json. Shared tables left untouched.
Next trace the sentinel iterator through 0x37c3570.
