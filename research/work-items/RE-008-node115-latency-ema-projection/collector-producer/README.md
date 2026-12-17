# RE-001 #3906 foundation — when does a latency batch reach the clock?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base ae62cc0d2ab23632ba94ab1ded44ef1940450a32.

## Evidence

Change types: non-ui

Proof of change: Previously the writer required prebuilt rows. Apply just
src/node115-base/tests/collector_producer.rs to the base and run the dev
command in replay.sh with only --test collector_producer. The error
headings are in before.log. DailyLiner::collect_latency now runs lookup,
projection and storage selection before acquiring the supplied time.
The two error variants model failure boundaries. They do not reproduce
unwinding or imply the original producer returns a Result.

At ELF VA 0x5a71e00 the build calls through 0x4d55b90 to 0x5b80ea0.
Both initial and subsequent searches invoke the same closure at 0x5a327a0.
A missing key advances iteration. Ordered zero bypasses division, whereas
a negative or unordered denominator branches at 0x5a328e4 to the assertion
ending in the call at 0x5a329d2. There is no partial success return there.
Even an empty normal build reaches the unconditional call at 0x5a71e10.
The consumer saves rows and owner pointers before the UTC call at
0x4e3dfca. The producer epilogue ignores its output. See offline.log
and the parent instructions.tsv for raw bytes and FDEs.

## Reproduce

Runtime logs: Run
`bash research/work-items/RE-008-node115-latency-ema-projection/collector-producer/replay.sh`
from the repository root and compare stdout with offline.log. This
rechecks the parent corruption controls and all 391 instruction rows,
then compares the sibling collector-key-input and collector-line
replays including their call displacement controls with saved outputs.

Test results: Nine tests passed in each locked offline Cargo profile.
The same fixture exercises both a physically split deque and a tree,
early and late assertions with a forbidden clock, invalid nanos,
unrequested invalid records, missing and repeated keys, negative zero,
empty and all-missing frames and exact file bytes after rotation.
Synthetic temporary files only. No captured execution, compiler identity
claim for this adapter or gate change. The owner layout and actual panic
path remain open. Next compare the producer with typed helper definitions.
