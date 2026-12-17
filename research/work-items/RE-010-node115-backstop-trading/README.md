# RE-010 node #115: what the backstop liquidator trades

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state.

## Question

How does the borrow-lend backstop liquidator decide what to withdraw, sell and buy?
`RE-010-node115-backstop-order` left open the caller `0x2a8be00`.

## Findings

`0x2a8be00` works on the account of the system address `0xbbbb…bb`. It does nothing unless
the switch at `+0x7bc` is 1.

1. `0x3699410` turns the account's positions into wei. Debts are rounded up, supply down.
2. For each token, the amount at hand is the supply, bounded by the pool's balance, plus the
   spot balance.
3. The needed value is the debt in token 0, plus the value of what is missing of each other
   borrowed token: the debt less the amount at hand. Values use the reserve's oracle price
   and are rounded up.
4. If the value of the token 0 at hand is below the needed value, each other token that is
   not borrowed is withdrawn, and its whole spot balance is sold.
5. If the needed value is not zero, token 0 is withdrawn. Then each borrowed token is
   withdrawn, and what was missing of it is bought.

Some effects are easy to miss:

- A token that is borrowed is never sold, even when the amount at hand exceeds the debt.
- The amounts to buy are fixed in step 3, before anything is withdrawn or sold.
- A sale is for all of the token, not for what is needed.
- A withdrawal that is refused ends the function with its status. Earlier withdrawals and
  orders stay. Other statuses are 3 for an amount out of range, 7 for a value out of range
  and 9 for a token without a reserve.

Reading the caller at `0x2be7c86`, not a run: on any status other than `0x11` it clears the
switch at `+0x7bc`.

`exchange::backstop_trading` has this as `trade_backstop`.

## Method

`verify.py` runs `0x2a8be00` from entry to return. The position values `0x3699410` and
`0x3693570`, the conversion `0x434f790` and the map code run as they are. Every case runs twice,
with its maps as trees and as rings; both runs must agree, and the state up to `+0x7c0` must
not change.

Hooks stand in for the withdrawal `0x2a890d0`, the order `0x2c75420`, the allocator, memory
copies and comparisons, the growing of the list of positions, and the report of a saturated
sum. The withdrawal hook adds to the spot balance, so a sale shows that the balance is read
again afterwards.

`src/exchange/tests/data/backstop_trading.tsv` has the 1,045 rows: 894 return success, 140 a
status and 11 panic on inconsistent metadata. The Rust code matches every row in debug and
release builds.

## Negative controls

Fifteen single-byte changes to the target's code each change a row or stop the run; the
first changed row is recorded. Seventeen wrong versions of the Rust source fail the replay test.

## Limits

- The withdrawal `0x2a890d0` was read but not rebuilt. `BackstopAccount` leaves it, and the
  join with `backstop_order`, to the caller.
- The defaults for an account without a row are built on first use. The run starts with them
  built and empty; that code was not reached.
- A saturated sum is also reported by `0x4524e40`. The Rust code saturates without a report.
  The sum of the values cannot saturate with the number of tokens tried here.
- `verification.json` lists every instruction that no row reached. Besides the two points
  above they are unwinding, padding, failed allocations, a tree of accounts with more than one
  level, the freeing of an empty tree, and a check for the reserve that `0x3693570`
  has already made.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-backstop-trading/verify.py
    python3 -m unittest tests.test_node115_backstop_trading
