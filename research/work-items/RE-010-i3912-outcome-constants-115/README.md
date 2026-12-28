# RE-010 #3912 · Optional fields in the UU vote

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 8772568004a. This covers the [wire record](../../../src/action-wire/src/user/nested/global.rs)
and its [exchange consumer](../../../src/exchange/src/global_actions.rs).
All observations come from static analysis. No node or chain action ran.

## Writer and regression

The writer at 0x28ee890 uses selector 90 (native word 110) and the literal
UU. It passes vote +8, +0x18, …, +0x68 to 0x25c8770, then vote +0x78
to 0x25c4d30 at 0x28eea55. The final field is den. The helper compares
its byte to 2 at 0x25c4d4c. [wire.py](wire.py) interprets these paths
with the [global vote model](../RE-005-node115-global-votes/votes.py).
It changes only the byte at payload +112 in two existing synthetic inputs.
Both array and map outputs end in c2 for false, c3 for true and c0 for
absent. All other bytes agree with the original records. The named
encoding retains the key even for nil.

The original fixtures covered only 0 and 1. The previous bool decoder
rejected the first nil array. The [regression test](../../../src/action-wire/tests/outcome_constants_115.rs)
checks the typed Option, both canonical encodings, the named action
selector, truncation and four invalid final bytes against [wire.tsv](wire.tsv).
Rejection tests describe the Rust decoder. We have no new evidence for
what a noncanonical native input reader would accept.

## Ordered updates

[paths.py](paths.py) checks the writer operands and three FDEs. It
follows the signed table entries from each dispatcher to these arms.

| Executor | Table | UU | Success |
| --- | --- | --- | --- |
| 0x28cd7a0 | 0x5fc024 | 0x28d09de | 0x28d5e01 |
| 0x538cd30 | 0x92246c | 0x538ff5b | 0x5394e95 |
| 0x5397b50 | 0x9226b4 | 0x539ad7b | 0x539fcb5 |

Present mti, mdo, mdod, mnd, mao, mnao and mnaq write successive qwords
at owner +0x258 through +0x288. Each unsigned value must be strictly
below 0x0ccc_cccc_cccc_cccc. On the first failure the executor returns
0x154 and the offending qword at output +8. Earlier writes survive.
Only then can den write a byte to +0x2aa. Tag 2 bypasses that store.
Both success paths set 0x1a2. The verifier rejects a changed displacement
or status at each numeric store or rejection and a changed den sentinel.

The [consumer tests](../../../src/exchange/tests/global_outcome_constants_115.rs)
exercise every rejection position, conflicting errors, sparse updates,
zero, the largest accepted value, true, false and absence. The Rust
owner uses wire names and a blank default. Initialization on a live
chain, integration with separate registration state, other selectors,
whole executor matches, unwind and linked identity remain open.

## Reproduction

The [offline log](offline.log) retains the static checks and selected
test output. Compiler warnings and local build paths are omitted.

```sh
p=research/work-items/RE-010-i3912-outcome-constants-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/wire.py"
python3 -B "$p/paths.py"
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline
cargo +1.95.0 test --manifest-path src/exchange/Cargo.toml --locked --offline \
  --test global_outcome_constants_115 --test global_vote_fields_115 --test global_auction_115 \
  --test global_main_dex_115 --test global_actions --test funding --test risk_step_whole_115 \
  --test cap_markets_vote_115
cargo +1.95.0 check --manifest-path src/exchange/Cargo.toml --locked --offline --tests
python3 -B research/work-items/RE-012-i3927-node-disabler-votes/verify.py
```
