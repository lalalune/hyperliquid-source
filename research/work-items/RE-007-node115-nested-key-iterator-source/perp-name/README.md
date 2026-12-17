# RE-007 #3916 risk — perpetual name allocation before event growth

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on ecd82e08251aa732c51c72c6913a2babfc8b572b.

## Reproduce

From project root, fresh work directories. Toolchain and input hashes
in results.txt. Only the independent Rust runs natively.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/perp-name
for i in nc nd; do bash "$q/replay.sh" work/$i | diff - "$q/results.txt"; done
for p in perp-status perp-dispatch; do bash "$q/../$p/replay.sh" work/reg-$p; done
readelf -rW artifacts/node/115/hl-node | grep 00000000064df508
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui

Proof of change: the infallible to_owned in src/node115-oracle-nested-keys/src/perpetual.rs
could only reach Decimals for the bad scale fixture. Rejecting its first
three-byte request now stops after take, before scale validation and event
growth. Existing dispatch and Market::build also use fallible reservation.

Runtime logs: results.txt retains exact FDE bounds, branch bytes, resolved
relative slots and the full comparison digest. Both visitor pairs from
../perp-dispatch reach the filtered or live clone via 0x5a17f97,
0x5a17fb1, 0x5a18357 and 0x5a18371. Null at 0x5181e7c or 0x5182c3b
bypasses memcpy (GLOB_DAT 0x64df508) and reaches 0x141e264 via
0x64df498. Its nonzero alignment branch passes (1,length) to 0x141e251.
The replay stops there. Empty or unavailable names skip the allocation.

Test results: 72/72 matching static projections including 52 name stops,
10 asset stops, two decimal stops and eight successes. Compared surviving
events, growth requests, both maps and pending heap through every failure
ordinal 1 through 12 on one and three byte names. Two alignment mutations
rejected. Two optimized builds agreed after remapping temporary source
paths (original probe hashes differed). Eight Cargo tests, 1762 builder
and 166 visitor regression cases passed. make verify passed. catalogue-check
reported stale README.md on the base before publication.

## Limits

Allocator, copying and diagnostics use hooks. Rust drops owned strings
on later scale errors. The instructions following the failure calls are
not evidence of fallthrough. Native unwind routing remains open. No
byte placement, mask, registration or gate claimed. Next check the spot
literal path and its ordering relative to token validation.
