# RE-006 #3915 | Advance TWAPs on missing market references

Orderbook, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 7b1575460db65981f2b7b7b0c2d31c869e8ca31c. Independent Rust in
src/node115-orderbook/src/twap.rs, applying the RE-006-twap-slice-115
observations to the integrated caller. No new dependencies.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0 (59807616e), Python 3.12.3,
Capstone 5.0.7 and GNU readelf 2.42, run

```sh
p=research/work-items/RE-006-node115-twap-advance-source/missing-reference
python3 "$p/check.py" | diff - "$p/edges.log"
cargo test --offline --locked --manifest-path src/node115-orderbook/Cargo.toml
```

## Evidence

Change types: non-ui

Test results: after.log records 16 passing tests. To reproduce before.log, use
tests/twap_reference.rs from this change on the base and append
`--test twap_reference missing_reference_reschedules_then_finishes` to the
Cargo command. The original run preceded addition of the one-sided test.

Proof of change: before.log shows the popped order stuck at counter zero.
Afterward a missing quote advances through midnight preserving nanos, requeues
once and finishes on the second skip for a 30 second duration. Both one-sided
perp books retain depth. The old valid-price and quantity-skip tests still pass.

Runtime logs: edges.log records the four unwind bounds, selected instruction
bytes, spot slot binding and eight rejected branch/call mutations. Static
only. ELF .text VAs are file offsets plus 0x1000. Perp at 0x5a30a8c and
0x5a33c0c checks both top words and their carry-free midpoint. Either zero
top forces the taken JNE. Spot at 0x5a31a6b and 0x5a3300b tests the result
through slot 0x64e8690 and takes JE on zero. Each taken path calls its
advance variant before storing tag 2. These observations explain why the
previous limit_price early return lost a state transition.

## Implementation and comparison

The caller now shares advance and logical finish cleanup with quantity skips
and submitted slices. Invalid tick with valid reference remains separate.
Fixtures assume an already popped key. Spot feed selection, native finish
events, error paths, allocator, unwind and full caller identity remain open.
No byte comparison, normalization or gate requested. Next trace the drain
that removes stale keys and batches eligible orders before slice dispatch.
