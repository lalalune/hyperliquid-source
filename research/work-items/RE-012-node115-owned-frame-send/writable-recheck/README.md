# RE-012 #3911 | Can writable readiness appear during waker installation?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 92cb123f50d8438617418cc0174e0dba36304d9d. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/writable.rs. Unchanged lock.
Prior static work RE-012-readiness-sample-generation-115. Existing
node115-vendor-5cfd010 is a Tokio dependency window. No new registration.

## Reproduce

Linux repo root with Rust 1.95, GNU readelf, Python 3 and Capstone.
Versions and hashes in tests.log and static.log. No captured execution.

```sh
p=research/work-items/RE-012-node115-owned-frame-send/writable-recheck
bash "$p/../timer-budget/run.sh" >/tmp/wbud 2>&1
sed -e "s|$PWD|<repo>|g" -e 's/ *$//' /tmp/wbud >"$p/tests.log"
python3 -B "$p/writable.py" >"$p/static.log"
bash "$p/replay.sh" >"$p/replay.log"
make verify catalogue-check
```

## Evidence

static.log includes three FDE hashes, sender and admission slices,
relative slots and complete lower FDE instructions (ELF VA minus 4096
for text offsets). Initial and retry calls load ECX=1. The readiness
base at state +128 makes the lower +16 sample the same +144 word as
the CAS. At 0x5cfd02b the mask is 5*mode+5. Only bits 1 and 3 count
for writes. Bit 31 selects shutdown. Generation is bits 16..23.

On a miss, 0x5cfd066 acquires the lock. Mode one picks the slot at
+64. A matching pair skips replacement. Otherwise clone precedes old
drop. At 0x5cfd0ed the sample repeats under lock, before 0x5cfd144.
Rust projects only usable event fields. The shutdown payload differs
between paths and is ignored by this caller.

## Results and limitations

Base required injected events (before.log from cargo test --test writable).
Now a real Waker drop publishes a second synthetic sample. The initial
noop.log shows a failed test oracle using will_wake on a no-op clone.
Replace that test observation with retained Arc counts. 126/126 rows
match for tag, live bits, generation and replacement. Seven immediate
mutations reduce agreement. EAGAIN clears 0x710007 to 0x710005, installs
the slot and resumes at 0x720002 without recharging. 23 tests per profile,
strict Clippy, allocator traces and prior comparisons passed. replay.sh
redirects the previous comparators to this build's logs in memory.
make verify passed. catalogue-check on base reports stale README.md.

Mutex poisoning recovery and SeqCst are adapter choices. No native lock
ABI, scheduler, contention, panic equivalence, normalized comparison or
gate claim. Next follow producer notification and slot removal for the
same state word.
