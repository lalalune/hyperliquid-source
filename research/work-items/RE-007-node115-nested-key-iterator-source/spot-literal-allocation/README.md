# RE-007 #3916 risk — fixed spot symbol allocation before validation

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on de1e0571c7d5fed3afba1b809fb8c7155641b272. Change types: non-ui.

## Reproduce

From repository root on Linux x86-64 with fresh work directories. Only
independent Rust probes run natively. The optional before comparison needs
the base commit available locally. No changes to the crate lockfile.

```bash
set -eo pipefail
p=research/work-items/RE-007-node115-nested-key-iterator-source
q=$p/spot-literal-allocation
for i in 4 5; do bash "$q/replay.sh" work/lit$i | diff - "$q/results.txt"; done
bash "$q/before.sh" work/lit4 work/litbase2 | diff - "$q/before.txt"
bash "$p/spot-status/replay.sh" work/litstatus
bash "$p/spot-series-probes/replay.sh" work/litseries
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
make verify catalogue-check
```

## Evidence

Proof of change: before.txt shows the same missing quote and invalid
scale reaching Token and Decimals in the old infallible literal path.
With the first allocation rejected, both now report Literal before token
validation. src/node115-oracle-nested-keys/src/spot.rs passes an optional
decision through Tables::dispatch_with_literal and uses fallible exact
reservation even in ordinary build and dispatch. The direct request
occurs only for effective id zero. The formatter branches bypass it.

Runtime logs: results.txt records versions, input hashes, complete FDE
hashes, branch bytes, literal bytes and relative call bindings. All
addresses are ELF VAs. See ../spot-dispatch for visitor xrefs. Filtered
0x51825a1 and live 0x5182aba call through 0x64df480 with nine bytes.
Success copies eight bytes from 0x7db4e1 and one from 0x7db4e9. Null
branches to 0x518260f or 0x5182b28, passing alignment one and size nine
through 0x64df498. At 0x141e264 the nonzero alignment selects 0x141e251
via 0x64df490. The interpreter stops at this diagnostic boundary.

## Implementation and comparison

Test results: two identical optimized runs. 72 matching projections
across both visitors including 30 literal stops, 28 pair stops, two
token and two decimal stops and ten successes. Rejections exercise
ordinals 1 through 12, including after previous appends. The transcript
checks requests, active event prefixes, both surviving maps and heap.
Both altered alignment immediates were detected. Ten crate tests passed.
Regression counts were 1120 builders, 126 dispatches and 64 multi-entry
dispatches. An initial build inlined Tables::build and the old symbol
comparison stopped. Keeping that entry separate restored measurement.
The shared 1680-byte Rust projection still differs from 1167 and 1304
target bytes. No masks, registration or gate requested. make verify
passed. Base catalogue-check reported stale research/catalogue/byte-coverage.json.

Allocator and formatter internals are hooks. The Rust error projects
the stop without assuming a native return. Cleanup and unwind remain
open. Next trace string ownership when decimal validation fails after
a successful allocation.
