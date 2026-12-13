# RE-010 · Order batch staging and admission

Component `action-dispatch`, arm 14, tag 0x94. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The implementation in `src/action-dispatch/src/order_batch.rs` and
`selection.rs` starts after both shared checks. It ends at the successful
priority check, before the 56-byte to 72-byte row transformation.

## Control flow

The [central entry](../RE-010-node115-fallible-handlers/README.md)
0x2c168e0 tests the reduction flag at row +0x36, selects every market,
and passes the original 20-byte user through 0x2c16c95 to 0x2e41890.
A later invalid asset or frozen token can therefore take precedence
over the first asset's execution path.

| Entry | Clone | Consumer | Perpetual preparation | Spot preparation |
|---|---|---|---|---|
| Ordinary | 0x2e41890 | 0x2c28f20 | 0x2d417c0 | 0x2d40ae0 |
| Timed | 0x59d68f0 | 0x5561980 | 0x59308b0 | 0x592fd30 |

The wrappers return a vector under variant 0. Empty input creates one
error item with code 0x6e. For a nonempty vector the first u32 at row
+0x20 decides which preparation function receives the entire batch.
The two unsigned comparisons at 0x2c28f53 and 0x2c28f60 select perpetual
for assets below 10,000 or in [110,000, 100,000,000). Other values take
the spot path, where exchange +0x42ac can produce a single 0x108 item.
This raw partition precedes preparation. Only valid assets reach the
consumer from the central handler.

All four preparation paths copy 64 configuration bytes from exchange
+0x3858 and call 0x3bf0630 with the full row span. Only grouping 3
supplies a nonzero bid. Status 0x1a2 continues and the delay value
is unused here. A priority error becomes one failed item. The Rust
projection uses the [recovered delay helper](../RE-010-node115-action-delay-seconds/README.md)
for positive bids, with the source configuration in
`HandlerContext::order_delay`. The zero-bid path always succeeds.
A missing configuration for a positive bid is an adapter error.

## Data layout

All offsets here start after the eight-byte action tag. The wrappers
clone the first 55 bytes of each 56-byte row. The adapter clears the
unused last byte. Duplicates and order survive. For a present builder
the second vector at +0x18 contains 32-byte shares. Its absence niche
is the word 2⁶³. The detached share bytes use header offset 0x20 from
the tag in `ActionView::strings`. The adapter checks the multiplication
by 32 and the detached byte count without applying a text length limit.
It does not read pointer values from the input.

The [signing writer](../RE-005-node115-order-signing/README.md) and
the calls at 0x2d44014 and 0x2218c19 connect the u64 fee at +0x30,
builder key at +0x38, and each share's u64 at +0 and key at +8.
The grouping table at 0x5eca24 resolves to na, normalTpsl, positionTpsl
and p. The last case reads the parameter after the grouping word.
These observations support the field projections. Builder approval,
fee distribution, row preparation, the [later 72-byte grouping check](../RE-010-node115-order-group-admission/README.md)
and book effects remain separate.

## Evidence

Change types: non-ui

Test results: Linux x86-64 at base
`043140db1f03cf49f10d462436a5f385ad28abb3`. Seven Rust order tests,
128 dispatch release tests including those seven, Clippy, 54 exchange
tests and three Python controls passed. Existing dependency warnings
remain. The full repository test run has separate failures.

Proof of change: [382 instruction sites](sites.tsv) in 14 FDEs,
[grouping targets and staging observations](records.json) and
[144 preparation probes](paths.tsv). The latter drive the original
consumer and preparation instructions in isolated memory. The probes
check the copied user, configuration, row span and bid. Allocation and
memcpy use host callbacks. The shared evaluator stops at 0x2e4193d
with an unsupported scalar move. The packet handles only the four
pinned movsd and movlps sites needed to transport the grouping word.
No shared tooling changed. The synthetic staging bytes exercise copy
behavior independently of native enum validity.

The test in `src/action-dispatch/tests/order_batch.rs` processes the
123 order inputs from the reproduced delay traces. Nine inputs fail
market selection and 16 are empty. Of the 98 reaching priority checks,
60 continue and 38 return the observed priority error. The corruption
tests change row offsets, share stride, asset thresholds and grouping
tests in memory. No node process ran and no byte credit is requested.

Runtime logs: [Offline comparison and test excerpts](validation.txt)
include both former forwarding errors and the corrected cases.

```sh
p=research/work-items/RE-010-node115-order-batch-handler
python3 -B "$p/verify.py"
python3 -B research/work-items/RE-010-node115-action-delay-seconds/probes.py
python3 -B -m unittest -v tests.test_action_dispatch_order_batch_handler_115
cargo +1.95.0 test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/action-dispatch/Cargo.toml -- -D warnings
cargo +1.95.0 test --offline --locked -j 2 --manifest-path src/exchange/Cargo.toml --tests
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
