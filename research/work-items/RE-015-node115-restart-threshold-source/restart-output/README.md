# RE-012 #3927 · Where does the restart worker's result go?

Node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4da1c2506d458297808567a82ecae99a27e8e35d.

## Reproduce

From the repository root with Python assertions enabled run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-output/replay.sh`.
[Offline log](offline.log) records versions, SHA-256 inputs, FDE extents,
selected image VAs with raw instructions, dynamic relocations and both
profiles. Only reconstructed tests run. No shell request is executed.

## Evidence

The [child](../restart-join/README.md) formerly received a synthetic
poll result. The following connects it to an actual producer and reader.

* Spawn 0x2b3c9d0 constructs a 256-byte image at rsp+128 with table
  0x6449b00 at +16 and tag 0 at +56. It copies this to the allocation
  returned on the normal path in R15 via RAX. The child stores that handle
  at +136. Table entries 0 and 3 relocate to 0x2b1d460 and 0x2b15630.
* Worker poll checks tag 0, takes the request by replacing its first
  word at +64 with the signed minimum and calls through 0x64e0a20 to
  0x1535fd0, which reads request byte 24. RAX is saved before conditional
  buffer release. Stage cleanup and tag 2 precede publication. On success
  0x2b1d703..720 prepares tag 1, zero result discriminator and the saved
  word. Stores through RBP at 0x2b1d767..77d place them at task offsets
  56, 64 and 72. No meaning assigned to unused payload bytes.
* Join poll 0x2e4adb0 initializes pending, dispatches via [task+16]+24
  and copies 32 bytes out. Reader tests the gate through 0x64dfe80 with
  task+96 as second argument. False preserves pending. True takes the
  stage, writes 2 before checking the old tag and requires 1. Otherwise
  the diagnostic at 0x6068d2 begins with the double-poll message.
  For pending destination the reader writes ready 0 and 24 bytes from
  +64. The child's zero discriminator therefore selects the worker word
  in R12 including null. A nonzero discriminator selects 0x2a90e10.

## Implementation and limits

src/node115-restart-delay/src/output.rs models one exclusive owner with
a borrowed worker input and externally supplied readiness. Six paths
in tests/output.rs exercise two suspensions each through Request::receive,
empty and embedded-NUL text, null, maximal word and injected error.
Further controls check running and repeated reads and single destruction
of either result. 13 tests pass per profile. 328 individual bit changes
to eleven address fields rejected. No masks, new compiled comparison or
gate. Existing foundation spawn, poll and reader windows retain ownership.
Worker internals, panic conversion, replacing a previously ready destination,
synchronization and scheduler remain outside this projection. Next resolve
the budget-dependent bypass of reader dispatch at 0x2e4aea3.
