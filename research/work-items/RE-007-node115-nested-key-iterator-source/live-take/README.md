# RE-007 #3916 risk — filtered precedence and live take

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 1da7eb1c5a8ec1d77a04345a32eeda3c850a93f0. Change types: non-ui.

## Reproduce

From repository root on Linux x86-64 with fresh output directories.
Versions, source hashes and probe digest are in results.txt. Only
independent Rust executes natively. The replay interprets target bytes.

```bash
set -eo pipefail
p=research/work-items/RE-007-node115-nested-key-iterator-source
for x in a b; do bash "$p/live-take/replay.sh" work/live-$x | diff - "$p/live-take/results.txt"; done
for x in filtered-take filtered-events; do
    bash "$p/$x/replay.sh" work/again-$x > work/again-$x.log
    diff "$p/$x/results.txt" work/again-$x.log || test $? = 1
done
cargo test --offline --locked --manifest-path src/node115-oracle-nested-keys/Cargo.toml
```

## Evidence

Proof of change: dispatch.rs previously stopped at take_filtered. State::take
now implements both successful payloads and the missing case. The earlier
RE-006-node115-twap-finish-source/order-ring-miss identified the empty
user rule. Here we compare actual ring mutation through both outer cleanup
calls and all remaining values, including when both maps hold the row.

ELF VA | Filtered call | Live removal | Last-row cleanup
---|---|---|---
0x5a10250 | 0x5a11b80 | 0x4ddfa30 | 0x4dddf70
0x5a10560 | 0x5a11970 | 0x4dde450 | 0x4ddfdc0

At first take +0x1af the live removal receives the child and key pointer.
Byte 34 equal to 2 leads to the 0xd4 failure before checking child length.
Success at +0x22b checks emptiness, prunes if necessary and returns tag
one with all 104 bytes. A filtered hit returns tag zero with 88 bytes.
Same offsets in the sibling. Rust requires valid variants and sorted
unique keys. Runtime logs: results.txt contains exact FDE ranges, hashes,
new removal and cleanup hex, counts in filtered/live/error order and
SHA-256 over LF-terminated lines including both maps. See ../filtered-events
for the two take bodies. No alignment or byte identity claim.

Test results: 1290 cases per take, 132 filtered hits, 339 live hits and
819 misses each. Sizes 0,1,2,5,9, wrapped heads, missing addresses and
u64::MAX included. Four altered error or variant immediates rejected.
Two optimized builds and replays agreed. Three Cargo tests passed.
Only dispatch and executable hashes changed on the two historical runs.
Current filtered-take probe 430daa96b75a240b7ccd71d628baa23a16ffc4803b81d2145954dc80f6b1c923
and filtered-events probe 9aa8c322c235be72e87879c831f642c4b76b39e4be3001f6a41b4eec9c5bd173.

## Limits

Memory primitives and frees use inherited hooks. Physical head, padding,
inactive fields, tree compaction, unwind and allocation failure remain
outside the comparison. No registration or gate. Next join dispatch
to tag-one builder inputs and verify duplicate queue behavior.
