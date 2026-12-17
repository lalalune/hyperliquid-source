# RE-012 #3911 | What wakes a pending owned TCP write?

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9266b6f065877d4ac5368669debfdf706dac3b62. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/notification.rs. Lock unchanged.

## Reproduce

From repository root on Linux with rustc 1.95.0, Python, Capstone and
GNU readelf (versions in tests.log and static.log), run
`bash research/work-items/RE-012-node115-owned-frame-send/driver-notify/run.sh`
and `make verify catalogue-check`. Only rebuilt Rust executes. The script
compares the previous budget, socket, registration and writable records
against fresh outputs via in-memory path substitution. Source digests,
offline Cargo flags, allocator probes and both profiles are in the logs.
before.log records cargo test --test notification against base with the
new test. An initial test name ending in matrix interfered with the budget
log parser. Renaming it to notification_cases restored the prior replay.

## Evidence and comparison

static.log records three FDE bounds and hashes plus producer slices
and the full wake body, ELF VA with text file offset VA minus 4096.
At 0x5ceeeb0 the CAS retry advances bits 16..30, keeps low six bits
and ORs the incoming RSI. At 0x5cef0a7 shutdown sets bit 31 at +144
before advancing the base by 128 and passing 63. Both call 0x5cfd1d0.
At 0x5cfd258 the incoming mask alone selects the +64 writer slot from
writable-recheck. The empty-list path unlocks at 0x5cfd461 before
consuming the saved pair via vtable +8. A reentrant callback checks this.

The previous sender needed manual word replacement and slot removal.
WriteDriver now connects both to TimedSender, including a read-only
publication racing EAGAIN that prevents clearing the older write event.
910/910 word, wake count and retained-owner comparisons across two
profiles match the instruction-derived projection. Six changed immediate
or displacement controls reduce agreement. Synthetic high-bit inputs
exercise masking only. No event after shutdown is required of a live caller.

## Limits

Single writer, no linked waiters or reader, no scheduler, panic, native
lock ABI or contention equivalence. SeqCst and poison recovery are adapter
choices. No compiled match, normalization, new registration or gate.
Wake is already a dependency window (node115-ovf-vendor-5cfd1d0).
Next decode raw event flags upstream of the CAS.
