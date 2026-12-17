# RE-012 #3911 transport | Reset a linked send timer without disturbing FIFO

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Test base b4817022ae0737c414368847ad8a44fc441a6828 plus the independent Rust
change in src/node115-owned-frame-send/lib.rs and tests/reset.rs. The
baseline probe ran at affe9dfab1deb8d3313c8b40e9cd434c47d757b7 with the
same crate. Only local node115-write-progress and node115-tcp-frame-plan
are dependencies. The frame builder, write progress, cooperative socket
poll, readiness, epoll and signal adapters are unchanged. This extends
the timer queue shared by arm, rearm, poll and cancellation.

## Observation

offline.log records tool versions, hashes and selected instructions at ELF
VAs. verify.py maps .text by section offset, checks four readelf -wf FDEs,
decodes each fully in Capstone x86-64 Intel mode and checks direct reset
jump destinations against instruction boundaries and the external tail.
At 0x5ceaf45 RCX is base+16. RAX from base+40 is therefore entry+24.
Unsigned JA at 0x5ceaf53 takes the slow path when RAX exceeds requested
RDX. Otherwise locked CMPXCHG writes RDX at base+40, retrying comparison
on failure. Success returns without touching entry+16. With timers enabled
the slow path jumps at 0x5ceaf91 to 0x5cea7c0. R14 and R12 carry entry and
tick. Removal consults entry+16 before shutdown at 0x5cea881. Normal
registration stores both words then calls 0x5cf6880. With cache zero,
decrement wraps and JB falls through to unpark for these inserted ticks.
In wheel poll, 0x5cf663d reads entry+24. When greater than the bucket tick
R8, 0x5cf665d branches to refresh entry+16 at 0x5cf66b0.

## Interpretation and evidence

Following the existing live-rearm and wheel-insert mappings, reset_linked_timer
preserves the original bucket and FIFO order through extensions and equal
resets. It finds the record by registered tick even after extension. A
shortening uses current state for the decision and the existing arm path.
before.log excerpts the first two tests using rearm_timer on base. Both
failed, including an extra unpark and FIFO reversal at equality.

Each route row gives requested tick, unparks, bucket 63 length, oldest
marker, registration and state. Two entries begin at 63, tracked first
with marker 1. All five rows per profile match the static branch projection.
Changing the actual JA opcode in memory to JAE loses equality, JB loses
four rows. Additional tests exercise cancellation after reclassification,
extension then shortening, pending and stale handles, and shutdown sampling.
57 tests per profile and strict Clippy passed.

## Replay from root

```sh
p=research/work-items/RE-012-node115-part-transport-13-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
s=src/node115-owned-frame-send
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$s/Cargo.toml" --release
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
make doctor
make verify
```

## Limits

Only initialized linked records and converted ticks through u64::MAX-2.
The mutex serializes the native CAS decision. Concurrent retries, detached
timer reset, clock conversion and native list ABI remain outside this
comparison. The next question is which send callers reuse a live timer.
No captured execution, normalization, new compiler identity or gate credit.
The reset FDE already has a Tokio dependency window in the catalogue.
