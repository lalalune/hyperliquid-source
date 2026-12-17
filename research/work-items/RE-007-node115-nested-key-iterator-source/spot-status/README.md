# RE-007 #3916 risk — spot status fields from removed rows

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 42da74958b27d1039bb250154de694a3f9bfec1f. Change types: non-ui.

## Reproduce

From the repository root on Linux x86-64 with fresh output directories,
the existing locked crate and versions recorded in results.txt, run

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/spot-status
for i in a b; do bash "$q/replay.sh" work/spot-status-$i | diff - "$q/results.txt"; done
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Proof of change: ../event-growth supplied opaque builder bytes. The new
src/node115-oracle-nested-keys/src/spot.rs consumes both Taken shapes.
Runtime logs: results.txt contains full file-backed ELF VA bytes for the
decoded FDEs [0x51821b0,0x518263f), [0x5182640,0x5182b58) and
[0x63efe40,0x63efeb1), four visitor calls and relative slot targets.
Only independent Rust executes natively. The static interpreter follows
rounding through slot 0x64e1890. The lookup returns a supplied side.
Formatting consumes the actual prefix and integer pointers using assumed
decimal rendering. Allocation always succeeds. Stops identify call slots
before panic, without modeling cleanup.

Pair stride 32 selects base and quote indices. Token stride 344 exposes
bytes 72 and 73. Their interpretation as size and wei decimals and the
trigger name are inferred. Both divide integer prices by the power at
quote[73] minus base[72]. Live zero price skips this lookup while filtered
still scales its additional field. All 256 table entries match repeated
binary64 multiplication. Time uses round(seconds × 1000), finite unsigned
saturation then integer division by 60000. Nonfinite rounded values give
zero. The live field at +56 uses a fixed 1e8 divisor.

## Implementation and comparison

Test results: two optimized rustc builds and transcripts agree. Seven
Cargo tests passed. Static comparison checks the symbol and active bytes
at +0..16, +40..49 and +56..119, omitting inactive payloads, allocation
identity and padding. Deterministic seed 3916 covers 520 filtered and 530
live successes, 16 pair bounds, 42 token bounds and 12 subtraction stops.
Four changed store displacements diverge. make verify passed. Base
catalogue-check reports stale README.md, outside this change.

The last JSON line retains the compiler body and both target hashes.
The 1168-byte shared implementation includes a fixture lookup and uses a
typed result. Neither target extent matches. No masks, registration,
dependency credit, whole-function equivalence or gate requested. Next
connect the base lookup at 0x3c087b0 and propagate failures into dispatch.
