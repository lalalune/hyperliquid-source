# RE-007 #3916 risk | Which position iterator buffers are retired?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 775f121215acd3bd033eb30ddea65eb4a156d0e5 reported tree nodes only.
Independent Rust in src/node115-position-transition/src/physical.rs now
uses a common occupied pass for ring destinations and reports the two
ring iterator releases in Storage::combine_with_releases.

## Reproduce

From root run
`bash research/work-items/RE-007-position-update-115/ring-retirement-420628f/replay.sh`.
The adjacent offline.log records source hashes, tools, FDEs and raw target
instructions. Only static parsing and synthetic Rust execution.
Also ran the sibling writeback-releases-3cd2689/replay.sh regression.

## Evidence

ELF VAs, .text offset VA minus 4096. Within [4205f50,42065c8) the ring
clone returned at 4205fb5 puts its live-sized capacity in R8 (see
ring-snapshot-45802d0). Descriptor tag 2 at stack +8 selects ring
storage independently of row tags. At 420626f and 42064f5 the two
exits skip zero capacity, otherwise calling slot 64df4a0 with the
pointer, capacity times 72 and zero. The first joins 42062c6 before
source traversal. The second joins 4206546 before output. The source
capacity is reloaded from R15 after removals, including tree conversion
below 32 at 3ce5e51 and collection at 3ce5ee9 (collect-prefix-3db0ea0).

## Implementation and comparison

Change types: non-ui
Proof of change: compare.py follows the decoded ring exits on synthetic
descriptors. Removal counts and snapshot sizes come from prior bounded
semantics. No invocation of the target. All four representation pairs,
empty and spare capacities, wrapped inputs, hits, misses, conversion and
promotion are included. The comparison covers ordered owner and byte
counts plus union length, without masks. The output hash freezes this
corpus. Suppressing both callbacks reproduces the former missing trace.
Test results: 39 tests per profile, 754 cases each, 364 snapshot and
597 source calls. Three mutations rejected including live-length source
and original destination capacity. Tree regression retained 74 cases and
799116 output bytes per profile.
Runtime logs: offline.log.

## Results and limitations

No allocator execution, native pointer identity, unwind, compiled match,
registry or gate claim. Growth and promotion allocations excluded.
Next trace the old ring consumed by 3dcb850 during conversion.
