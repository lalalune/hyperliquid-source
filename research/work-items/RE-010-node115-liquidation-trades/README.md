# RE-010 node #115: the trades made from a borrow-lend liquidation

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state or the trade record.

## Question

`0x36961e0` plans a liquidation and `0x3695880` moves the shares. The step in `0x2bdf8f0` then
makes a list from the plan at `0x2be9235..0x2be97a7`. What is in that list, and at what price?

## Findings

They are finished trades, not orders. For each supply taken, `0x2c80670` makes one record in which
the liquidated account sells to the liquidator `0xbbbb…bb`. No book is read.

1. **Price when everything is taken.** All supplies are sold at the same part of their oracle prices:
   the value of the debts, rounded up, over that of the supplies, rounded down (`0x2d27720`). The
   part is 1 if the supplies have no value. It can be above 1.
2. **Price when a part is taken.** Each supply has its own part of the oracle price, from the plan.
   The wei come from the shares and the supply index at that moment, rounded down.
3. **Rounding.** One is taken from the part and added again, so a part of `2^-54` or less becomes
   zero. The price is rounded to the nearest integer and is at least 1. An infinite price also becomes 1.
4. **Pair.** It is the first pair that the token lists with token 0 as quote. The size is in lots of
   that pair's base token, rounded down, and is cut so that the price times the size is at most
   `10^18`. A size of zero still makes a trade.
5. **Nothing at all.** If any token has no reserve, or any value or amount is out of range, there are
   no trades. The shares have already moved by then.

Token 0, and a token without such a pair, are left out. They take no order number.

| Offset | Trade record of `0x288` bytes |
| --- | --- |
| `+0x000`, `+0x128` | the side of the liquidator, then that of the account: order number at `+0xf8`, address at `+0x100` |
| `+0x250`, `+0x258` | price, pair |
| `+0x260`, `+0x268` | size, price times size |
| `+0x270` | oracle price |
| `+0x278`, `+0x284` | time, and a byte that is 1 |

Both sides have the same order number, from the word at `+0x38` of the state, which is then
incremented and saturates.

`exchange::liquidation_trades` has this as `liquidation_trades`.

## Method

`verify.py` runs the block from `0x2be9235` to `0x2be97a7`, or to `0x2be965c` if there are no trades,
with the functions below it. The frame holds what `0x3695880` hands back. Every case runs four times,
with the reserves and the plan's map as trees and as rings; the results must agree. Only the order
number may change in the state, and only the list may stay allocated.

Hooks stand in for the allocator, memory copies and comparisons, `round`, and the report of a
saturated sum.

`src/exchange/tests/data/liquidation_trades.tsv` has the 785 rows. The Rust code matches every row in
debug and release builds.

## Negative controls

22 single-byte changes to the target's code each change a row or stop the run. 19 wrong versions of
the Rust source fail the replay test.

## Limits

- What becomes of the list is not covered. `0x22f09c0` gets it with the word `0x80008` if everything
  was taken and `0x90009` if not, and `0x241a3c0` takes the result.
- The first half of the step, at `0x2be880a..0x2be90c0`, which chooses the accounts and counts them,
  and the second look at the account after the trades are not covered.
- `0x449bd50` can refuse a trade whose value does not fit. The limit on the size rules that out here.
- The Rust code does not report saturated sums.
- `verification.json` lists the instructions that no row reached. Apart from that refusal they are
  unwinding, a failed allocation, saturated sums and padding.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-liquidation-trades/verify.py
    python3 -m unittest tests.test_node115_liquidation_trades
