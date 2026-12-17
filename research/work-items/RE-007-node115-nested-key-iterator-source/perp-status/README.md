# RE-007 #3916 risk — perpetual statuses from removed rows

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on d9db2c7aa3565a84c9c1e4b69aae63802a406324.

## Reproduce

From the project root on Linux x86-64 with fresh directories, using the
versions in results.txt. Only reconstructed Rust executes natively.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/perp-status
for i in a b; do bash "$q/replay.sh" work/perp-status-$i | diff - "$q/results.txt"; done
for p in spot-status spot-dispatch; do bash "$q/../$p/replay.sh" work/regression-$p; done
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui

Proof of change: ../queued-events used synthetic bytes. RE-006-node115-twap-perp-status-scale
covered selected filtered divisions. Market::build in
src/node115-oracle-nested-keys/src/perpetual.rs now handles both removed
payloads, including descriptor mismatch, name, rounding, active fields
and conditional stops. The shared projection in spot.rs retains separate
metadata closures and live divisors. Names and field meanings are inferred.

Runtime logs: results.txt contains both whole FDEs at ELF VA
[0x5181da0,0x51821a5) and [0x5182b60,0x5183012), four caller rel32
edges, round and the power table check. Selection / 10000 must match
descriptor +80 and remainder must be below +16. At +8 the 32-byte rows
supply name pointer/length at +8/+16 and size exponent d at +29.
A miss can still emit an empty name when both live sizes and price
are zero. Filtered trigger always needs 6-d even for absent price.
The initial shared 1e8 divisor failed on the first live row. At
0x5182f07 the actual divisor at 0x4599a0 is 1e6. The first two fixtures
freeze 1500000 mapping to 1.5 and the second-size stop.

Test results: two identical optimized runs, 864 successful projections,
151 missing assets and 747 decimal stops across 1762 comparisons.
Four mutated output displacements diverged. Eight Cargo tests and
1120 spot builder and 126 spot dispatch comparisons passed.

## Limits

Static integer/SSE interpreter with allocator, memcpy and panic hooks.
Empty pointer 1 is checked before redirecting zero-length reads.
No ownership, unwind, inactive padding or exception environment claim.
Final JSON records the optimized 289-byte wrapper, distinct from both
targets, with shared projection outside it. No mask, registration or gate.
Next connect both perpetual visitors to this implementation and check
the queue and event state after early stops.
