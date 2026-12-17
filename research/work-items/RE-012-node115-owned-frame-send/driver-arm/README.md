# RE-012 #3911 | Does registering a chunk timer wake the driver or the task?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 785baa1083269184b6c9faa318b3c87421dc4df9. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/schedule.rs. Cargo.lock unchanged.

## Reproduce

From root run bash research/work-items/RE-012-node115-owned-frame-send/driver-arm/run.sh
using Rust 1.95.0, GNU binutils and Python with Capstone. tests.log and
static.log include input hashes and versions. Static ELF and synthetic
offline tests only. before.log records the missing function on base with
cargo +1.95.0 test --offline --locked --manifest-path src/node115-owned-frame-send/Cargo.toml --test schedule
after adding the fixture.

## Evidence

Text ELF VA minus 4096. static.log checks FDEs and direct calls or jumps.
The initial Sleep record has +48 zero, +56 all ones and no task handle.
0x5cf2e46 calls the lazy converter which passes the entry at +32 and
driver at +80 to 0x5cea7c0. The shutdown check at driver +48 therefore
samples the same byte as +128 on return. An all-ones entry skips removal.
A detached active entry is an additional test of the suffix after removal.

At 0x5cea881 shutdown preserves an already completed entry or fires
status one. Otherwise the requested tick goes to state and registration.
The elapsed tag from 0x5cf6880 leads to status zero. Both completions
set the wake bit, retaining the handle for a busy registrar or taking it
for dispatch at +8 after unlocking. On successful insertion the unsigned
comparison at 0x5cea975 skips unpark if cache minus one wraps or decrements
to a value below the requested tick. Thus empty cache or strictly earlier
request calls 0x5ce09a0 under lock. The cache stays unchanged. With elapsed
63 the 64 and 65 requests share a coarse boundary, distinguishing requested
tick from that boundary at cache 65.

## Implementation and limits

arm_timer transfers the record to process_timers or returns a detached
completion. The test waker and driver callback check lock state. armrow
gives cache, tick, shutdown, old state, busy, returned, registered, state,
result, wake word, retained handle, wakes and unparks. 192/192 comparisons
across dev and release agree with decoded branches. Ten byte mutations
reduce agreement. An offline stalled TimedSender connects chunk_deadlines,
lazy_timer, arm_timer and poll_entry at elapsed 63 and queued 65. For 65
the driver processes the same entry before registration, one possible
interleaving. Both consume one budget unit and time out. 51 tests per
profile, strict Clippy, allocator probes and prior replays pass. make
verify passed. make catalogue-check still reports stale shared README.md.

Two independent overflow-checked builds agree at 863 bytes versus the
599-byte target. compiler.hex is compiler output only. See result.json
and static.log for full hashes and open relocations. No masks, aligned
comparison, registration or gate. Existing dependency window
node115-tokio-scheduler-5cea7c0. This models detached entries with a
shutdown snapshot and an unpark callback. Native synchronization, handle
ABI and simultaneous access while linked remain open. Next trace removal
at 0x5ce29a0 and pending unlink at 0x5cea840 for rearming a live timer.
