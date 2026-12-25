# RE-012 #3927 | Runtime root String scanner and child error precedence

Component node-runtime. Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base dc5f4624f68fabaf398ebbce9923bda3c784f966.
Independent MIT Rust in src/node-runtime/src/cli.rs and
src/node-runtime/tests/root_occurrences.rs.

## Evidence

Change types: non-ui

Proof of change: the command-only parser used to stop on missing or
repeated --key before a root lookup miss or a failing child. It now
returns separate unknown names to the scanner, counts same-name bare
occurrences and postpones duplicate rejection until the child succeeds.
Attached text remains data. All inputs are synthetic labels.

Runtime logs: static.log pins the replayed instruction bytes and FDE
records in [registration](../frontend-root-occurrences/target.log) and
[long lookup](../root-chain/runtime-long-miss/target.log). At linked VA
0x564dd11 the three-byte name comes from 0x92ab2c. Flags 0x424 lack
mask two. Slot +40 resolves to the infallible String callback 0x564e0f0.
Separate long tokens pass the classifier at 0x162ce33 and bypass value
consumption at 0x1631290. Name splitting at 0x1631b16 precedes the
lookup miss at 0x1631f8d, with settings bits 18 and 35 clear. The error
exit at 0x163207a bypasses recursion. In contrast, a repeated match
increments the bucket at 0x1667736. Only successful recursion at
0x1633e56 reaches parent validation at 0x16343d1 and its threshold of
two at 0x1651a06. Replay checks six corrupted classifier/error bytes,
wrong callback slot and inverted multiple flag.

## Reproduce

At repository root, Python 3.12.3 and rustc/Cargo 1.95.0 debug.
Add the fixture alone to base for before, then apply the parser change.

    p=research/work-items/RE-012-node115-cli-command-factory/runtime-root-occurrences
    bash "$p/replay.sh" | diff - "$p/static.log"
    bash "$p/test.sh"
    bash "$p/../frontend-root-occurrences/test.sh"

Test results: before.log has 30/36 duplicate matrix mismatches and four
unknown-name failures. after.log and frontend.log retain offline test
results (8 runtime and 19 front-end tests passed) and hashes without dependency build chatter. No command dispatch
or captured execution. No compiled-byte identity or gate claim.
Display actions are outside this API. Cross-option pending transitions
and simultaneous parent errors remain unresolved. Next trace a bare
--chain followed by --key with a valid child.
