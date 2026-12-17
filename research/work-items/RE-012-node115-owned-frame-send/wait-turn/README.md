# RE-012 #3911 | From frame readiness to a single Linux wait

Transport, node #115 Linux x86-64
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base db6e5f2b518fc3e522d3e66a42f322376d0505f8. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/wait.rs. Lock unchanged.

## Reproduce

Run from repo root on Linux with rustc 1.95.0, GNU readelf, Python and
Capstone. Run bash research/work-items/RE-012-node115-owned-frame-send/wait-turn/run.sh
then make verify catalogue-check. Tests and offline probes only. Versions
and hashes in tests.log and static.log. Earlier comparisons are replayed
without rewriting their packets. before.log captures cargo +1.95.0 test
--manifest-path src/node115-owned-frame-send/Cargo.toml --locked --offline
--test wait with this test on the base. catalogue.log records base packet
verification and the separate stale shared README.md failure.

## Evidence

Previously callers supplied successful batches. wait_epoll now takes a
duration and a single injected wait and feeds its initialized prefix into
dispatch_epoll. static.log shows the focused instructions and relocations
within the 729-byte Driver::turn FDE at ELF VA 0x5ceed20 (file VA minus
4096). RDX and ECX carry seconds and nanos. 0x5ceed75 recognizes absent
duration. Addition of 999999 ns carries at 999000001 and falls back to the
original duration on seconds overflow. The wide product, reciprocal shift
and two clamps yield ceil milliseconds limited to signed INT_MAX even for
Duration::MAX. At 0x5ceedeb the old length is cleared before epoll_wait.
Negative EAX reads errno via 0x64dffc8. Only 4 reaches cleanup and normal
return. Other errors enter the diagnostic branch at 0x5ceef89.

## Results and limits

158/158 static operand comparisons across dev and release, 72 time inputs
and seven result cases per profile, all seven mutations detected. 33 tests
per profile, strict Clippy, allocator probes and previous comparisons pass.
The Rust error value exposes the fatal edge without reproducing panic
formatting or unwind. No native wait, pointer ownership, kernel writes,
registration cleanup or full driver equivalence. Existing vendored Tokio
window node115-thinlto-5ceed20 stays dependency credit. No compiled
comparison, masks, new registration or gate. Next follow 0x5ce08ab into
the signal consumer after turn.
