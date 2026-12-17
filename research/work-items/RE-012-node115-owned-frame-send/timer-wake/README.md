# RE-012 #3911 | When does a TCP park release timer wakers?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c2f251cd3a32c5972231a7654eaa3071ce554a7a.
Independent Rust in src/node115-owned-frame-send/lib.rs and tests/timer_wake.rs.
Cargo.lock unchanged.

## Reproduce

From root run bash research/work-items/RE-012-node115-owned-frame-send/timer-wake/run.sh
with rustc 1.95.0, Python, Capstone and GNU binutils. tests.log and
static.log include versions and hashes. Only local Rust probes execute.
before.log records cargo +1.95.0 test --offline --locked --manifest-path
src/node115-owned-frame-send/Cargo.toml --test timer_wake with the new
test on the base tree.

## Observations and mapping

ELF text VA minus 4096. static.log covers the park tail jump 0x5cfe088
and entire FDE 0x5ceaa20..0x5cead37. CMOVA clamps the sampled tick
against elapsed once. Poll at 0x5ceaa76 yields an entry or null.
A terminal +24 word skips processing. Otherwise +56 clears and +24
becomes all ones. The CAS loop ORs bit 1 at +48. Only previous zero
takes the +32 pair and clears the interlock, skipping a null vtable.
The count comparison at 0x5ceab19 uses the old count. After index 31,
unlock precedes FIFO vtable +8 calls at 0x5ceab7a, followed by relock.
Null poll calls next expiration at 0x5ceaba7. CMP/ADC makes a present
tick at least one and CMOVE maps absent to zero. The cache store +40
precedes unlock and the remaining FIFO calls at 0x5ceac16.

## Results and limits

The test passes the park_timer result and cache after simulated park_io
into process_timers. Wake probes require try_lock success and retain
FIFO IDs and observed cache. In the 33-entry future case the first 32
see 64 and the last sees 72. Tests include a clock behind elapsed and
empty queues. 43 tests per profile, Clippy, allocator probes, prior
replays and make verify catalogue-check passed. Static branch projections
match 32/32 firing rows and 40/40 batch traces across two profiles.
Seven instruction changes reduce agreement.

Two independent release builds yield identical 1893-byte compiler.hex
against 791 target bytes. See result.json and unresolved relocations
in static.log. No alignment or masks. Existing dependency window
node115-w3-thinlto-vendored-crates-5ceaa20. No registration or gate.
Owned completed records and std mutex are adapters. Concurrent registrar
races, lock slow paths, unwinding, concrete vtables and target allocations
remain open. Next trace the busy registrar's consumption of bit 1 and
its deferred wake back to the chunk timeout poll.
