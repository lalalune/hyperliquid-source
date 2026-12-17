# RE-008 #3926 consensus proposal deadline

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 65dff2e48d2e2cf803470f76e671a7b66e47741f. Independent MIT Rust.

## Reproduce

From the repository root with the tool versions in after.log and trace.log

```sh
r=research/work-items/RE-008-node115-hotstuff-vote-and-qc
for p in proposal-time-limit proposal-prefix-watermark; do
  bash "$r/$p/replay.sh" | diff - "$r/$p/trace.log"
done
python3 "$r/proposal-sort-26d3cc0/compare.py" | diff - "$r/proposal-sort-26d3cc0/trace.log"
cargo test --offline --locked --manifest-path src/node115-consensus/Cargo.toml
make verify catalogue-check
```

## Evidence

Change types: non-ui
Proof of change: before.log shows the missing Rust deadline. voting/proposal_time.rs now filters candidates between ancestor and state exclusions and feeds the existing sort, prefix and watermark. One nanosecond changes whether an oversized head blocks a later row.
Test results: 69 passed, both earlier packet replays unchanged. Initial make verify passed. catalogue-check failed on shared stale README.md (exit 2).
Runtime logs: after.log records Rust tests and historical inputs. trace.log records ELF VAs, FDEs, resolved relative relocations, data, instructions and offline differential output. No captured execution.

## Observations and inference

0x2e11a27 calls the proposal body. 0x2e1436a saves the state triple.
0x4593e8 supplies binary64 10.0. The nonnegative exponent 0x402 path
of 0x15ed960 yields 10 whole seconds with zero fractional remainder.
The nanosecond clamp leaves this unchanged. 0x162a9a0 removes a leap
second's extra billion before adding the positive delta and splitting
at 86400. Valid times carry zero or one day, passing both range tests.
0x16290d0 preserves year flags within a year and otherwise uses 400-year
cycles. Zero selects the maximum triple at 0x4679d0. Signed date then
unsigned second and fraction comparisons skip strictly older deadlines.

The Rust calendar uses weekday arithmetic. The independent oracle reads
both target tables and bisects absolute days. 14472/14472 output triples
match across negative and positive cycles, endpoints and leap seconds.
16/16 one-bit instruction controls detected. Valid internal timestamps
only. No generic floating conversion, malformed date semantics, caller
byte identity, relocation closure or gate claim. Next connect iterator
record fields to selection and verify the deferred size load.
