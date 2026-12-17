# RE-010 node #115: the last two SetBole variants

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state.

## Question

What do variants 4 and 10 of the `SetBole` vote do? They were the two left open by
`RE-010-node115-set-bole-adl`.

## Variant 4: how fast the backstop liquidator trades

The vote holds an optional number as text. `0x22d9600` checks it, `0x421e630` converts it
to binary64, and the handler stores it at `+0x670`. Without a number the setting is cleared.

| Input | Result |
| --- | --- |
| longer than 100 bytes | `0x158` |
| not a number | `0xb0` |
| below zero | `0x154`, without a value |
| zero or more | stored |

`0x276e8c0` reads the setting as a time constant in seconds. It places the orders of the
system address `0xbbbb…bb`. From the size that its caller wants to trade:

1. It takes the part `1 - (1 - t/c + (t/c)^2 / 2)`, where `c` is the setting and `t` the
   interval. This is close to `1 - exp(-t/c)`. With no setting, or with `c < t`, it takes
   everything. At `c = t` it takes half.
2. It caps the size at `5 * 10^13 / price`.
3. It raises the size to 1.2 times the smallest order value of the pair, rounded up. This
   comes last, so an order can exceed the cap and the size that the caller asked for.

The interval is the period at `+0x718` divided by 1000. That comes from reading the caller
at `0x2be7c3e`, not from a run.

## Variant 10: `TestnetAction`

The vote holds a user address and a borrow-lend action: an optional amount as text, a token
and an operation. It runs the action for that user.

- On chain 3, mainnet, it is refused with `0x91` before anything else is checked.
- A token outside the spot metadata gives `0xfa`. The amount can then fail with `0x158`,
  `0xb0`, `0x172` for zero, or `0xac` when it is negative, too precise or too large.
- `0x2c74e40` then does the work, and its result is the result of the vote. The users' own
  borrow-lend actions use the same function; see `RE-010-node115-borrow-lend-dispatch`.

`exchange::set_bole` has these as `SetBole::TimeConstant`, `backstop_order_size` and
`TestnetAction::call`.

## Method

`verify.py` runs all three `vote_global.rs` handlers from entry to return, and all three
copies of the order function. The copies must agree on every row. The rest of the exchange
state, up to `+0x7c0`, must not change.

The operation `0x2c74e40` is a hook that records its arguments and returns either success
or a refusal of `0x70` bytes, which must come back unchanged. The other hooks are the
placing of the order, the smallest order value of a pair, the two conversions from 128-bit
integers to binary64, and those of the earlier packets.

| Rows in `src/exchange/tests/data` | Count |
| --- | --- |
| `set_bole_time_constant.tsv` | 74 |
| `set_bole_testnet_action.tsv` | 305 |
| `backstop_order_size.tsv` | 384 |

The Rust code matches every row in debug and release builds.

## Negative controls

Eleven single-byte changes to the target's code each stop the run. Ten patch one of the
copies, which then disagree; one stores an invalid option tag. Thirteen wrong versions of the
Rust source fail the replay test.

## Limits

- The target's name for variant 4 is not known.
- `TestnetAction` is matched to variant 10 by its two fields and the mainnet check. The
  link from name to number was not traced.
- The Rust code stops at the call of `0x2c74e40`. `exchange` does not yet join it to the
  implementation in `action-dispatch`.
- The caller `0x2c75420`, which chooses the size and the price, was read but not rebuilt.
- `verification.json` lists the instructions that no row reached: unwinding, refusals that
  an earlier check makes unreachable, sizes of `2^63` or more, and replies to the order
  other than success.
- No machine code was matched, so no gate, byte count or progress figure changes.

This packet also repairs a wrong-source control in `tests/test_node115_set_bole_votes.py`.
It had failed since the `Adl` variant added a second copy of the line it replaces.

## Replay

    python3 research/work-items/RE-010-node115-set-bole-testnet-action/verify.py
    python3 -m unittest tests.test_node115_set_bole_testnet_action
