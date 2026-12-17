# RE-012 #3911 | Can the chunk expire inside waker registration?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d48137c278340a3ddd3ee63130a247cc1d16d168. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/poll_entry.rs. Same Cargo.lock.

## Reproduce

From root run bash research/work-items/RE-012-node115-owned-frame-send/entry-poll/run.sh
with Rust 1.95.0, GNU binutils and Python with Capstone. Offline synthetic
writer and static ELF only. Versions and hashes in tests.log and static.log.
before.log records cargo +1.95.0 test --offline --locked --manifest-path
src/node115-owned-frame-send/Cargo.toml --test poll_entry with new fixture
on base before renaming entry_matrix to entry_cases to avoid matching an
older trace parser. Initial comparison script also double-counted profiles.
There are 60 input tuples per build.

## Evidence

ELF text VA minus 4096, rodata VA equals offset, data.rel.ro VA minus
8192. static.log pins the FDEs and relocations from 0x5ab689a through
0x5ce953e or 0x5ce9595 to Sleep poll 0x5cf2d30..0x5cf2fef and from
0x5cf2e94 to the registrar. After optional lazy initialization, bit 0
selects driver offset 0x160 when set or 0x240 when clear. The +144
nanosecond sentinel precedes the +128 shutdown byte. Diagnostic bytes
at 0x94ca6b and through descriptor 0x64c6130 support those names.
Both failure paths skip registration. Otherwise +64 is registered
before +56 is sampled. Only all ones consults +88. Nonzero status
takes the diagnostic path. Zero returns AL=0 to the timeout branch.
Pending returns AL=1 and refunds the limited unit.

## Implementation and scope

TimedSender now consumes a real TimerRecord decision through the existing
chunk_deadlines and lazy_timer closures. An old handle's destructor fires
on replacement. This tests the permitted interleaving, without claiming
a specific target destructor. The new handle wakes once and the chunk
times out on that poll. A second test switches tasks across two stalls,
fires, resumes and checks a single initialization and charge. entryrow
records budget, nanoseconds, shutdown, tick, status, race, route (pending,
timeout, disabled, shutdown, error), initialized tick, remaining units,
yields, new handle retained, wakes, release and final state.

## Results and limits

46 tests per debug/release profile, strict Clippy, allocator and previous
replays pass. 120/120 rows agree with the branch projection. Nine byte
mutations reduce agreement. make verify catalogue-check passed. Optional
cargo fmt --check reports pre-existing differences at lib.rs:872 and
tests/adversarial.rs:57 outside the edits.

Two independent overflow-checked builds match each other at 426 bytes
(compiler.hex). The whole target spans 703 bytes and includes TLS and
initialization delegated here to the caller. No alignment or masks.
See result.json and static.log for raw comparison and open relocations.
Existing dependency node115-rust-vendor-w6-vendored-crates-5cf2d30.
No registration or gate. Driver snapshots, mutex, panic strings and host
I/O errors are adapters. Native handle ownership and intrusive queue
membership remain open. Next trace insertion at 0x5cea7c0 through
the immediate expiry versus queued paths and connect the same timer
ownership to driver processing.
