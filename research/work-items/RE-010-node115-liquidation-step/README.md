# RE-010 node #115: the step that liquidates borrow-lend accounts

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state.

## Question

Earlier packets cover the scan, the planner, the transfer of shares and the trades on their own.
`0x2be7d3f..0x2be7db7` of the periodic step `0x2bdf8f0` joins them. Which accounts are liquidated, in
what order, and what is recorded?

## Findings

1. **Plans first.** Every account that the scan lists is planned before the first plan is carried
   out. So no plan sees what the liquidator takes from another account in the same step, and a cap
   at `+0x680` is compared with what it owned before.
2. **A check for some accounts.** If the mode byte of the account (`0x2a8a770`, `+0x3c`) is 4 and bit 0
   of `+0x7b8` is clear, `0x2c38bc0` looks again before planning:
   - neither its perps nor its debt are at risk any more: it is left alone;
   - otherwise its orders are removed (`0x2bf9910`, reason 13), and both are looked at again;
   - if only the perps are then at risk, it is left alone here, and no counter says so.
3. **Refused plans.** An account for which the planner returns a status goes into a set at `+0xb78`.
   The step goes on.
4. **Other statuses** end the step and switch borrow-lend off at `+0x7bc`. What was done before stays:
   removed orders, refused accounts, counters, and liquidations already carried out.
5. **Settlement.** The trades go to `0x22f09c0` with the spot state at `+0x80` and `0x80008`, or
   `0x90009` if a part was taken. Its events go to `0x241a3c0`. Without trades neither is called.

The counters are at `+0xa78`, and for each account in the map at `+0x9b0`. They saturate. Only accounts
with the check are counted. Each has one group for a part and one for everything:

| Offset in the counters | Meaning | Group chosen by |
| --- | --- | --- |
| `+0x40`, `+0x48` | checks, removals of orders | |
| `+0x50`, `+0x78` | planned | the check |
| `+0x58`, `+0x80` | healthy when checked | the scan |
| `+0x60`, `+0x88` | healthy once the orders were gone | the scan |
| `+0x68`, `+0x90` | still at risk without the orders | the scan |
| `+0x70`, `+0x98` | still at risk after the liquidation | the check |

`exchange::liquidation_step` has this as `liquidate_accounts`, on top of the four earlier modules.

## Method

`verify.py` runs the step from `0x2be7d3f` to `0x2be7db7` with the scan, the planner, the transfer, the
trades and all map code below it. Every case runs four times, with accounts, reserves, positions and
balances as trees and as rings; the results must agree. The state below `+0xb90` may change only in
the accounts, the order number, the switch, the counters and the set, and nothing may leak.

Hooks stand in for the mode of an account, the margin of its perps `0x2a84e60`, the removal of orders,
the two handlers of trades, and the lookup of an account's counters. The last checks the key. The
removal of orders may change a debt, so that the second look differs from the first.

`src/exchange/tests/data/liquidation_step.tsv` has the 859 rows. The Rust code matches every row in
debug and release builds.

## Negative controls

22 single-byte changes to the target's code each change a row or stop the run. 22 wrong versions of
the Rust source fail the replay test.

## Limits

- What the hooked functions do is not covered. The names for the mode and the perp margin describe
  how the step uses them.
- A status from the look after the trades was not reached, since the reserves do not change in the
  step. The Rust code treats it like the other statuses.
- The oracle refresh `0x369a480`, the liquidator's trading before the step and the time test before
  both are not joined here.
- `verification.json` lists the instructions that no row reached. Apart from that status they are
  unwinding, the registration of a metric, plans with a tree of more than 64 supplies, and the exit
  without trades. The last two are covered in `RE-010-node115-liquidation-trades`.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-liquidation-step/verify.py
    python3 -m unittest tests.test_node115_liquidation_step
