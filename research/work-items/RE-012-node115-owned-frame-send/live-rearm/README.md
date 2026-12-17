# RE-012 #3911 | Move a linked TCP chunk timer before rearming

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d62dc1ccd5a09dc39e2bdc6e09f2fc7a7e5e9b6f. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/live.rs. Lockfile unchanged.

## Reproduce

From repository root run bash research/work-items/RE-012-node115-owned-frame-send/live-rearm/run.sh
with Rust 1.95.0, Python Capstone and GNU readelf. tests.log and static.log
record hashes and versions. Offline tests and static ELF inspection only.
before.log excerpts cargo +1.95.0 test --manifest-path src/node115-owned-frame-send/Cargo.toml --offline --locked --test live
with the fixture on base, which only accepted detached timers.

## Evidence

See static.log for ELF VAs (text file offset VA minus 4096), complete
FDE hashes, the registration prefix and the full slot helper. The call
at 0x5cea839 extends the driver-arm packet and the observation in
RE-012-snapshot-tcp-wheel-unlink-115. State +24 all ones skips removal.
For linked records +16 all ones selects the pending list at driver
+24/+32. Otherwise +16 XOR elapsed selects a level, capped before BSR.
The helper shifts the registered tick by six times level, masks six bits
and toggles occupancy only on empty. The pending tail store rejoins
link clearing at 0x5cea85b. Both paths precede the shutdown check.

## Implementation and comparison

rearm_timer removes and enters the existing arm path under one lock.
The optional Arc identity and atomic location hint replace intrusive
pointers for safe FIFO access. A stale or foreign handle returns NotQueued.
Tracking uses the constructor and changes Rust struct literal compatibility.
Only well-formed lists built through insertion and polling are modeled.

moverow gives elapsed, registered, level, slot, size, removed FIFO index,
remaining IDs after rearm, first expired ID and later occupancy. The initial
oracle missed the same-slot append at 63 to 64 (48/56). The corrected
comparison accounts for reinsertion before polling. Changing 43 to 42
initially escaped detection. Adding tick 128 separates those multipliers.
64/64 debug and release rows agree, all four operand corruptions reduce
agreement. Pending tests rotate removal order after cascading through 64.
53 tests per profile and strict Clippy passed. make verify and catalogue-check
passed. No new compiled placement, masks, byte credit or gate. Existing
windows already cover both addresses. Native concurrent access remains
open. Next follow the TCP cleanup call through 0x64dfe40 to 0x5ceafd0.
