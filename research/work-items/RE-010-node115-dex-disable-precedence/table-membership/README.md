# RE-010 #3920 DEX custom margin table membership

Component dex-registry. Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 490427d3aa2579a1e0b9e2356687f1e608ad7198.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). From root run
`bash research/work-items/RE-010-node115-dex-disable-precedence/table-membership/replay.sh`.
Only independent builds run. Tool versions, source hashes, FDEs,
ELF VA bytes and both compiler bodies are logged.

Proof of change: Baseline E0432. IndexedMetadata in
src/dex-registry/src/registry/tables.rs now checks the same object's
custom tables before parsing. 0x446bf88 passes RSI unchanged.
At 0x3c42279 unsigned IDs >=50 take the membership path.
Subtracting [metadata+48] from zero overflows only for 1<<63.
That selects a tree with root +56 and height +64.
The [prior path](../../RE-007-node115-asset-registration-path/README.md)
lists displacement 0x2cc. The first key is actually +0x2c8 because
RDX starts at -1. The length word at +0x2f6 bounds the scan.
Equality exits before height decrement. The first greater key or end
selects the edge at +0x2f8+8*i if height remains. Null root or
exhausted height yields 0x16a with the original ID at output +4.
Otherwise the flat representation calls 0x4556c50 at 0x3c42437
and accepts RAX zero. Store names and payload types are inferred.

Test results: 22 tests and two doctests per profile. table_keys.rs
checks 12,420 membership and rejection pairs against unsigned linear
membership and target branch order, including split buffers, absent
keys, threshold bypass and conflicting overlength input. A synthetic
first key is missed after shifting by four bytes. A changed RET fails
raw comparison. The isolated alloc search for a 72-byte row matches
283/283 bytes twice with no masks, calls or code relocations.
See result.json and source.hex. This repeats the dependency already
registered as node115-risk-margin-search-4556c50, with the isolation
method from [RE-007](../../RE-007-node115-margin-search/README.md).
The ordinary 380-byte member probe inlines both paths and has no
standalone target FDE. No caller identity, malformed store handling,
unwind equivalence, new window or gate claim. Next bind indexed
metadata to the selected clearinghouse in the registration step.
