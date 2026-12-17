# RE-012 #3911 | How does the parked TCP driver remove due timers?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base af24912d63c4e87635ba119d4620ac17507d0c9e.
Independent Rust in src/node115-owned-frame-send/lib.rs and tests/timer_poll.rs.
Unchanged Cargo.lock.

## Reproduce

From root run bash research/work-items/RE-012-node115-owned-frame-send/timer-poll/run.sh
with rustc 1.95.0, Python, Capstone and GNU binutils. Only offline
Rust probes execute. Versions and hashes in tests.log and static.log.
before.log records cargo +1.95.0 test --offline --locked --manifest-path
src/node115-owned-frame-send/Cargo.toml --test timer_poll on base with
the initial test before changing its registered tick to 64.

## Static observations and inference

ELF VA minus 4096 for text. static.log preserves full 0x5cf6510..0x5cf6876
FDE disassembly and caller 0x5ceaa76. The tail at +24 is popped before
the selector call at 0x5cf657f. A future slot stops the scan. Otherwise
the occupancy bit is cleared and both endpoints detached before iteration.
The +24 entry word must be below -2 unsigned. At or before the selected
tick CAS changes it to -2 and +16 becomes -1. Insertion at +16 of the
wheel and removal at +24 imply FIFO. Later deadlines update the registered
word and reinsert using the highest differing bit of deadline and slot
tick, capped to six levels. The checker uses BSR/XOR/multiply/shift from
the image independently of Rust integer division. Elapsed advances by slot
until the pending queue drains, then advances to the requested tick.

## Results and limits

41 tests per profile including reserved states and backward time, Clippy,
allocator probes and earlier replays passed. 1152/1152 static observations
across both profiles, 555 distinct deadlines, seven mutations detected.
Two release builds produced identical 1114-byte compiler.hex against 870
target bytes. See result.json and unresolved relocations in static.log.
No masks or aligned comparison. Existing dependency node115-ovf-vendor-5cf6510.
No registration or gate requested. Exclusive FIFO snapshots omit pointer
identity, concurrent CAS retries, allocator equivalence and panic formatting.
Diagnostic errors terminate a snapshot. Next follow the returned record
through wake extraction and lock release at 0x5ceaa87.
