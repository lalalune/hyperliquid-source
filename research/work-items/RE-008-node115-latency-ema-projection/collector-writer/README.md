# RE-001 #3906 foundation — where do projected rows land after rotation?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 5e66f50ac629f4f4179f2c428f1bcdab955385dc.

## Evidence

Change types: non-ui

Proof of change: The previous collector-sample used a mock rotation and
byte sink. Applying only tests/collector_writer.rs to this base and
running the dev test below with just --test collector_writer gives
before.log. DailyLiner::write_collector now takes ownership of Rows
and feeds the existing sample conversion and JSON frame through actual
rotation, lazy open, record cadence and extra flush. The typed Chrono
view uses the same seconds and checked nanos as the packed frame.

The sibling collector-line replay checks the complete caller and encoder
FDEs, 21 broken displacements and 16 damaged digit cases. At ELF VA
0x4e3dfca UTC precedes the call at 0x4e3e01a to 0x1546570 via 0x64e0f80.
At 0x1546582 the mode byte selects hour comparison via 0x64e0f58.
An unequal hour or date takes the replacement branch even for older
samples. Daily mode compares only the date at 0x1546643. The consumer
checks +0x48 after rotation, opens via 0x64e0020 before dropping the old
writer, then publishes date and hour at +0x98 and +0xa8. The return
from 0x50e89d0 precedes publication at +0x9c and checks of +0xaa,
the global switch and stream presence. Rows::json_line supplies LF, so
the adapter passes the bytes directly to RecordWriter::write_record.

## Reproduce

Runtime logs: From the repository root run
`bash research/work-items/RE-008-node115-latency-ema-projection/collector-writer/replay.sh`
and compare stdout with offline.log. This uses locked offline Cargo,
local synthetic data and temporary files removed on success. Only
reconstructed tests run. No captured executable runs.

Test results: Eight tests per profile passed, including exact reads
before drop for empty, 64-hit, 65-hit and single-hit frames, backward
rotation, repeated writes to the same hour and 2^32 seconds. Invalid
nanos, negative time and calendar overflow preserve the last timestamp
and prior bytes. Replaying collector-clock-chain/check.py also produced
identical stdout, compiler.hex and records.json on the updated tree.
The supplied clock models failure with Result. Panic unwinding, allocator
layout, failing file systems and full caller machine code remain open.
No window or gate requested. Next verify the concrete producer handoff
at 0x5a71e10 including how key filtering failures skip the writer.
