# RE-001 #3906 foundation — sampled collector time

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on base 8f81c1dfecfbaff340677b96e9b8f399a7687856.

## Evidence

Change types: non-ui

Proof of change: The prior collector-calendar exercised the overlapping u32
domain of a different conversion. Applying only tests/collector_sample.rs
to the base gives before.log. The new src/node115-base/src/time.rs adapter
feeds the existing collector Stamp from the independent time producer.
From repository root run
`bash research/work-items/RE-008-node115-latency-ema-projection/collector-sample/replay.sh`.
Use the same cargo test invocation with --test collector_sample alone for
the baseline.

Runtime logs: offline.log records source hashes, tools, ELF VAs and raw
instructions. Replay first requires identical collector-line and collector-json
logs in the sibling packets, including FDEs, the caller at 0x5a71e10 and
their corrupted digit, separator and edge controls.

The call at 0x4e3dfca via 0x64e0990 reaches 0x1629690. Clock ID zero
goes to 0x5c842e0, whose unsigned qword comparison rejects nanos at or
above one billion. The subtraction at 0x5c84210 against zero returns
a failure tag for negative time. On success the UTC body divides by 86400,
checks signed CE day range, calls through 0x64dfff0 and stores date,
seconds and nanos at +0/+4/+8. The consumer copies +8 into the row
frame at 0x4e3dff4, rotation at 0x4e3dffe and write argument at 0x4e3e10f.
The row frame goes via RDX to 0x50e89d0 and through the reference chain
at 0x50e8a1c to 0x4fcd860. Callback 0x57a6f10 advances four bytes at
0x57a6f4a before jumping through 0x64e1160. The callee loads seconds
at 0x162a76e and fractional nanos at 0x162a770. The billion adjustment
at 0x162a789 therefore cannot trigger on a valid reading here.

Test results: 10 tests per locked offline profile. Each exercises the
prior calendar suite and 240 new consumer calls crossing 64/65 retained
keys, a missing key, enabled/disabled, ten instants and six fractions.
Independent Chrono Debug and formatted keys check 120 written frames.
Negative seconds, invalid raw nanoseconds and calendar overflow fail
before writer entry. Rotation and IO are injected, panic paths become
errors and no target runs. No new compiled window or gate. Next check
the full UTC thunk and compiler-generated clock callee together.
