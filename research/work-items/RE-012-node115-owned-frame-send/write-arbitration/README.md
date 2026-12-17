# RE-012 #3911 | Which wins when a TCP write and its deadline are ready?

Transport, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base caebc092c686f59965e86a5354de18028025ae6a.
Independent Rust in src/node115-owned-frame-send/lib.rs and tests/arbitration.rs.
Unchanged Cargo.lock. No node execution or network.

## Reproduce

Run from repository root with cached Rust 1.95.0 dependencies, GNU readelf,
Python 3 and Capstone. Versions and hashes are in static.log and tests.log.

```sh
d=research/work-items/RE-012-node115-owned-frame-send/write-arbitration
python3 "$d/check.py"
bash "$d/../pending-body/check.sh"
cargo +1.95.0 clippy --offline --locked --manifest-path src/node115-owned-frame-send/Cargo.toml --all-targets -- -D warnings
make verify catalogue-check
```

## Evidence

static.log gives ELF VAs, bytes (text offset VA minus 4096), full FDE
decode lengths and the indirect call relocation. In the body called at
0x5ab6d5e (sibling codec-continuation), a positive count loops through
0x5ab67d0. Zero remaining selects success. Zero progress and ordinary
errors converge at 0x5ab6851. All three clear r15d and bypass the timer.
Only tag 2 from 0x5cdfc90 sets r15d to one and reaches the call through
0x64e1358 at 0x5ab689a. Nonzero AL sets state three and returns pending.
Zero AL runs cleanup including 0x5a52490 and selects the timeout formatter
at 0x5ab6961 (see RE-012-node115-chunk-write for label and Display).
On this path r14d is one, so 0x5ab69d5 cannot re-suspend. Ordinary
completion sets it to zero. Either expiry or converted error exits via
0x5ab6af1. Nine branch inversions fail the pinned instruction predicates.

## Results and limits

Before, the new integration test failed to compile (before.log, cargo
test --test arbitration against the base with the new test only).
Now poll_with_deadline accepts an external poll callback. WouldBlock
models tag 2 and TimedOut represents elapsed. The ordinal follows the
wire offset divided by 4,000,000. Seven tests and eight ownership traces
pass per debug/release build. The tests force ready success, zero and
error after partial progress, then pending and expiry on chunk two.
No change to blocking I/O or Tokio. No native timer construction,
TLS, ABI, linked comparison, masks, registration or gate claim.
Next recover timer ownership across chunk changes and cancellation.
