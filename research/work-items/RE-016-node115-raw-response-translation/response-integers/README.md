# RE-011 #3922 • forwarded integer payloads and sign boundaries

Component evm-rpc, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 372ba7b6448d3d8340c57d3fbd154e9c5b7311c9 stopped at every numeric
value. collect.rs now resumes the existing scalar reader at that stop
for both array elements and object values. The previous two collector
probes explicitly reject out-of-scope numeric fixtures.

## Reproduce

From repository root on Linux x86-64 with versions in offline.log.
Only static target reads and offline execution of rebuilt code.

```sh
s=src/node115-raw-response-translation
e=research/work-items/RE-016-node115-raw-response-translation
for f in response-integers response-array-collector response-object-collector response-value-scalars; do python3 -Bu $e/$f/check.py; done
for opt in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $opt -q; done
cargo clippy --offline --locked --all-targets --manifest-path $s/Cargo.toml -- -D warnings
sha256sum artifacts/node/115/hl-node $s/{*.rs,Cargo.lock}
```

## Evidence

Change types: non-ui

Proof of change: ELF VA 0x17072d2 calls 0x17061f0. The negative arm
consumes '-' and clears edx at 0x17063ff. Positive digits enter
0x1700040 with edx=1. The cursor advances before first digit validation.
Leading zero peeks the next digit without consuming it. Both invalid
cases give 13. EOF after minus gives 5. The last accepted prefix is
1844674407370955161 with digit at most 5. Larger appends call through
0x64e1340 before consuming that digit. Rust checks multiply and add.

0x16ffcf0 dispatches '.', 'E', 'e' before testing polarity. Nonnegative
integers retain kind 1. For negative input NEG then JS selects kind 2,
including the minimum signed word. Otherwise the unpack at 0x16ffd77
combines the two halves with constants from 0x451210. Subtracting
0x450170's two biases gives low32 and high32 times 2^32. The sum gets
the sign bit and kind 0, preserving -0. Assumes default nearest-even
binary64 rounding. The immediate at 0x170641e maps kinds 0/1/2 to
tags 10/4/8. Stores at 0x1706d0f and 0x1706d25 write tag and payload.

Runtime logs: offline.log records indexed FDE bounds, focused bytes,
constants, Rust commands and results. check.py reconstructs SSE lanes
from target data independently of the Rust cast. Cases include powers
of two, rounding transitions near both integer limits, invalid bytes
after minus, leading zeros, and stops before float continuations.

Test results: 21,673 comparisons passed. Mutating negative zero and MIN
each changes one comparison, moving cursor 25 at continuation changes
20 and moving syntax cursor 8 changes 256. Regression counts 3,745
arrays, 2,451 objects and 8,950 scalars passed. Both profiles passed 19
tests each and Clippy passed.

No compiled comparison, masks, registration or gate proposal. No error
formatting, indirect overflow helper closure, decimal fractions or
exponent parsing claimed. Next resolve how 0x1705d50 prepares collected
entries for the two alternatives called at 0x175140e and 0x1751436.
