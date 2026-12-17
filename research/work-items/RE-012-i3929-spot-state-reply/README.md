# `spotClearinghouseState` and `maxBuilderFee` replies of node #115

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static reading only. The target was not run.

The [writer](../RE-012-node115-spot-state-json-schema/) of the spot reply was known.
This packet adds how its numbers are made from the state, and uses it in `hl-node`.

## Observed in the target

`0x296a390` makes the spot reply from the state. For an account with mode below 3:

| Step | Behaviour | Address |
|---|---|---|
| Balances | `total`, `hold` and `entryNtl` words per token, from +0x3f0 | `0x296a3bb` |
| Order | token index | `0x26cf181` |
| Left out | rows with zero `total` and zero `hold`. `entryNtl` is not looked at | `0x294cde0` |
| `coin` | `USDC` for token 0, otherwise the name of the token | `0x3c49700` |
| `token` | the index, but left out for outcome tokens | `0x2f0e659` |
| `total`, `hold` | divided by 10^weiDecimals, as binary64 | `0x2f0e662`, `0x2f0e6f2` |
| `entryNtl` | divided by 10^8 for every token | `0x2f0e6c9` |

The numbers are strings with one to ten decimals, through `0x2edf980`, as in the
[clearinghouse reply](../RE-012-position-integer-115/clearinghouse-json/).

`maxBuilderFee` is the fee word as a bare integer, and 0 without an approval. That is
the result of the [builder reader](../RE-001-node115-integration-20261217/builder-reader/).

## In `hl-node`

`src/hl-node/src/spot_state.rs` makes the spot rows and passes them to
`info_api::response::spot::write_spot_state`. Before, the reply had raw words, a
local layout and extra members. `maxBuilderFee` was a local object with a rate, and
is now the rate in tenths of a basis point.

## Limits

- `hl-node` has no outcome tokens, EVM escrows or account modes. It never writes
  `evmEscrows`, `portfolioMarginEnabled` or the margin members, also where the target
  would. The path for modes 3 and up is not followed here.
- `ignorePortfolioMargin` is read, and has no effect.
- The table of units in the target has 25 entries. More decimals were not followed.
- The target panics on a balance of a token that does not exist (`0x3c49793`).
  `hl-node` answers 500.
- `hl-node` stores the approved fee as a binary64 rate, the target as an integer.
  The reply rounds to the nearest integer.

## Checks

```
python3 research/work-items/RE-012-i3929-spot-state-reply/check.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test info_state --test offline_server_and_state_api
```

`offline.log` has their output, and nine deliberate faults in the source that each
fail a test.
