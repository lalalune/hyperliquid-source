# RE-012 #3911 | Where does the lazy TCP deadline land?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 335720884e02ed3ca7f538e51b1e50d3b6f5ba5e. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/insert.rs, unchanged Cargo.lock.

## Reproduce

Run bash research/work-items/RE-012-node115-owned-frame-send/wheel-insert/run.sh
from root with Rust 1.95.0, GNU binutils and Python with Capstone. Offline
only. tests.log and static.log record versions and hashes. before.log is
cargo +1.95.0 test --offline --locked --manifest-path src/node115-owned-frame-send/Cargo.toml --test insert
on base with the new fixture. initial.log retains the first failed assertion
that the pending record still held tick 64. The earlier timer-poll trace
shows the pending state changes to MAX-1 and registration to MAX.

## Evidence

ELF VA minus 4096 for text, direct VA for rodata. static.log verifies FDEs
and the lazy tail jump at 0x5ceae3e through 0x5cea8d0 to the full
0x5cf6880..0x5cf69bf body. The all-ones state branches to the diagnostic
at 0x94d3b8. State +24 is copied to +16 before the unsigned comparison.
At or below elapsed the caller gets tag one and the entry. Above elapsed
the level uses the highest bit of capped XOR, flipped low bit and multiply
by 43 then shift by eight. The six-bit slot indexes a 16-byte list pair.
The new head links to the former head and sets occupancy at +0x408.
RDX returns the requested tick even for a coarse slot.

## Comparison and limits

insert_timer now selects a slot or returns ownership to the caller. Assume
valid level indices and detached entries, using oldest-first VecDeque in
place of native links. insertrow gives elapsed, requested tick, level and
slot (6/64 for elapsed), returned tick or state, registration. 150/150
rows across dev and release agree with a decoded operand projection. Six
mutations reduce agreement. MAX-1 is a helper boundary outside lazy input.
A shared bucket feeds poll_due and process_timers. 49 tests per profile,
allocator checks, strict Clippy and prior replays passed. make verify
passed. make catalogue-check reported stale shared README.md on base.

Two independent overflow-checked builds yield identical 217-byte sections
against 319 target bytes, no masks or alignment. compiler.hex, result.json
and static.log retain output, raw mismatch and open relocation records.
Already covered by dependency node115-ovf-vendor-5cf6880. No registration
or gate. Native links, malformed level diagnostics and panic ABI remain
open. Next connect immediate completion and cached-tick unpark at 0x5cea7c0.
