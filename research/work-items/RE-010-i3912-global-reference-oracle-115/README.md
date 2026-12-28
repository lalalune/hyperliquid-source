# RE-010 #3912 · TT reference oracle votes in the three #115 executors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7c694fe9b44. Static ELF virtual addresses. No node execution.

## Evidence

Change types: non-ui

Proof of change: [Exchange::apply_global](../../../src/exchange/src/global_actions.rs)
now accepts [the wire vote](../../../src/action-wire/src/user/nested/global.rs)
and records [the changes](../../../src/exchange/src/global_actions/reference_oracle.rs)
in the main [PerpPriceState](../../../src/exchange/src/perp_prices.rs).
Previously this reached Unsupported. The disabler manifest follows the
dispatcher edit after its original comparison passed again.

### Observations

[paths.py](paths.py) checks the signed serializer table at 0x5fc954.
Entry 89 selects 0x28eea5f with literal TT, index 0x59 and three fields.
This corrects the C label in the [consumer packet](../RE-010-node115-vote-reference-oracle-changes/README.md).
The [wire replay](../RE-010-i3912-tt-optional-settings-115/README.md)
establishes the optional mode and flags in all three positions.

| Executor | TT entry | Common conversion | Coin conversion | Scalar conversion | Apply |
| --- | --- | --- | --- | --- | --- |
| 0x28cd7a0 | 0x28d0b02 | 0x28d0b85 | 0x28d4ea6 | 0x28d6b7b | 0x28d6c42 |
| 0x538cd30 | 0x539007f | 0x5390102 | 0x5393f4c | 0x5395c16 | 0x5395cdc |
| 0x5397b50 | 0x539ae9f | 0x539af22 | 0x539ed6c | 0x53a0a36 | 0x53a0afc |

Each entry reaches 484 instructions and 28 calls before the shared
success block or a return. The walk follows both successors of conditional
branches, treats calls as returning and excludes unwind edges. The script
removes one instruction at a time to check necessary predecessors.
The main DEX lookup with index zero, conversion of d and both collection
checks precede the sole call to 0x42096d0 on the saved base +0x1a0.
Empty collections can skip row validation. None of the seven rejection
edges per copy can reach an insertion, application or the success block.

- All nine conversions reach [0x46c83b0](../RE-005-i3912-compiled-46c83b0-115/README.md).
  Check n before r. Reject n from 0xccccccccccccccc inclusive with 0x154.
  Reject text above 100 bytes with 0x158. Propagate decimal errors and
  reject ordered values below zero or at least one with 0x155.
- Both collection limits are 10,000 inclusive. The first loop checks coin
  length before 0x421a8b0 looks up the exact bytes. The helper returns
  0x68 for a miss and otherwise returns 10000 times the DEX index plus
  the row. Only then is the setting converted. Three successive keys
  share that index with leading words 1, 0x101 and 0x201.
- The scalar loop passes through the scalar tag in the second byte with
  a zero first byte. The consumer patches the common fields individually.
  For each supplied key it removes an all-absent record and replaces any
  other record in full.

### Inference and limits

The model uses the existing reference key names and decimal converter.
It takes unique map entries in traversal order. It represents logical
contents without reproducing tree order or raw duplicate handling.
The common setting records changes relative to a caller-supplied starting
PriceConfig. Its initial values, price engine integration and NaN
reachability remain open. Missing main returns MissingMain in the exchange
model, where the native helper unwraps. Index overflow is unsupported.
The status projection omits owned error strings and native cleanup.
No byte identity, owner reassignment, unwind equality or gate change.

Test results: [four new tests](../../../src/exchange/tests/global_reference_oracle_115.rs)
cover both container modes, all five keys, merge, replacement, removal,
error order, UTF-8 byte length and unchanged state after late failure.
Repeated entries in the size probes are synthetic inputs to the handler.
All 39 focused tests passed. Each executor rejected six independent
in-memory byte changes to a length, branch, conversion call, key, offset
and application call. No binary bytes were changed on disk.

Runtime logs: [offline.log](offline.log) records the resolved calls,
mutation sites, test results and disabler replay. Repository verification
stopped at the separate evm-rpc handlers.rs digest mismatch.

## Replay from the root

```sh
p=research/work-items/RE-010-i3912-global-reference-oracle-115
python3 "$p/paths.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-012-i3927-node-disabler-votes/verify.py
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline \
  --test global_reference_oracle_115 --test global_quote_flags_115 \
  --test global_token_flags_115 --test global_outcome_constants_115 \
  --test global_vote_fields_115 --test global_auction_115 --test global_main_dex_115 \
  --test global_actions --test funding --test risk_step_whole_115 --test cap_markets_vote_115
```
