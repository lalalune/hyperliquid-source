# RE-012 #3927 · Restart task join registration

Node-runtime on Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 478a71960191e63f2de5a40cf1adcbf083b4ce0e.

## Reproduce

From project root run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-readiness/replay.sh`
with Python assertions enabled. [Offline log](offline.log) includes versions,
input and trace digests, FDEs, raw image VA instructions and both builds.
Only the Rust reconstruction runs. Trace files are under work/.

## Evidence

The restart reader at slot 0x6449b18 calls through 0x64dfe80 with
task and task+96. The second relocation resolves to the 610-byte FDE
0x5cdb250..0x5cdb4b2. The two words compared at +16/+24 of argument
two are therefore at task+112/+120. The two XORs and OR require equality
of both vtable and data. The completion flag (0x02) returns ready before any
slot access. With 0x10 set, equal wakers return pending. Otherwise
0x5cdb32f attempts to withdraw registration after checking interest
(0x08), completion and registration in that order. Completion here
preserves the previous slot. The AND clears 0x12, equivalent to clearing
0x10 since completion has just been excluded.

Both installation paths clone before dropping the old slot and recheck
interest, absence of registration and completion. Completion here instead
drops and empties the slot. CAS at 0x5cdb2cf or 0x5cdb385 publishes
registration, retrying with the observed header on contention.

## Results and limits

Previously Stage::read needed an externally supplied boolean. The new
src/node115-restart-delay/src/readiness.rs supplies it from an atomic
word and exclusive slot. Tests compose it with poll_join, including
completion injected by dropping the old waker on both installation paths.

17 tests pass per profile. A noop waker clone did not reliably compare
equal even against the same input in dev. The identity fixture now uses
an Arc-backed Wake. The independent stable-state model reads tests,
branches and masks from the ELF. All 1024 rows agree per profile.
Columns are low byte, old slot (empty/same/different data/noop), outcome
(pending/ready/panic), final header and final slot. Ignoring data breaks
64 rows and reversing completion breaks 1024. Invalid states are controls,
not claimed reachable. No forced withdrawal race, exhaustive interleaving,
panic payload, ordering beyond x86 observation or compiled match claimed.
SeqCst is a conservative implementation choice. The foundation window
already covers this helper. No masks or gate request. Next follow
worker completion at 0x2b34500 to the registered wake callback.
