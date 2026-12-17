# RE-004 #3913 fees | Shared volume tables across descriptor boundaries

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d66b6f4f2f991f2936d8cc2f453f779aca472544. Independent Rust, static observations and synthetic fixtures.

## Evidence

Change types: non-ui

Proof of change: Previously the descriptor required a resolver supplying already selected totals. VolumeSegments::fold_maps in src/node115-fees/src/vlm.rs now takes one shared set of resolved maps for all four segments. The original callback path uses the same key iterator. tests/shared_maps.rs supplies real reverse bucket layouts, distinct first and last key bits, misses and repeated hits.

In ELF VAs [0x5ab7f60,0x5ab80cb) the incoming state pointer saved at RSP+16 reaches RSP+8 via 0x5ab7fdc. Single calls through 0x561dba0 dereference twice. The middle call passes the address of RSP+8 directly and 0x543e12c dereferences once. Both access +0x7c8/+0x7d0 with stride 0x510 and spot +0x3f0. The middle loop inlines the perp lookup with seeds +0x98/+0xa0 relative to the DEX, matching map +0x60 and seed offsets 56/64. It calls the same hash, probe and spot lookup. R12 and R14 reset on each nonempty DEX pass per user. The raw spot carry uses a complement and unsigned comparison at 0x543e430/488. RSI alone threads the scaled sum through the back edge.

Runtime logs: offline.log records instructions, FDE and differential samples. Replay verifies complete sibling segmented-fold and lazy-volume-fold logs including versions, FDEs, hash vectors and default stores. From repo root with assertions enabled run

```sh
python3 research/work-items/RE-004-node115-vlm-accounting/shared-segment-maps/replay.py
cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fees_vlm_accounting_115 tests.test_fee_solvency_and_vlm_gates_115
```

Test results: 29 Rust and five Python tests passed in tests.log. All 1080 values and event counts matched the decoded caller walk with summarized lookups. Each nonmissing key has raw MAX in each map, hence one raw carry per perp when spot is included. With all segments, six hits contribute weights 1,2,4,1,4,4. Two further keys miss. Changing the scaled load to +88 fails. The baseline catalogue check reported stale README.md before edits.

## Limits

Resolved pointers, valid lengths and returning diagnostics assumed. Synthetic upper tag bits probe width. No captured execution, native ABI, unwinding, compiled comparison, masks, registration or gate claim. Next connect batch selection and signed thresholds to this fold.
