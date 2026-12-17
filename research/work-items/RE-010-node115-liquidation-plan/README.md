# RE-010 node #115: how much of a borrow-lend account is liquidated

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state or the plan.

## Question

The scan `0x3698ee0` lists accounts with a flag, and `0x3695880` moves shares as a plan says.
`0x36961e0` makes that plan. What does it take from the account, and at what price?

## Findings

With the flag, part of the account is taken:

1. **Supplies.** Of each supply that has an LTV, 0.2 of the shares is taken.
2. **Price.** It is the oracle price less a haircut `h = 0.99 (1 - w)`. `w` is the last of the
   three weights in `RE-010-node115-backstop-withdrawal`: `(2 + ltv) / 3`, or
   `3 ltv / (1 + 2 ltv)` below one half.
3. **Cap.** The map at `+0x680` can hold a cap for the token. If what the liquidator would then own
   (spot balance, supply and what is taken) is worth less than the cap, a haircut of 0.01 or more
   is multiplied by that value over the cap, but stays at least 0.01.
4. **Debts.** The proceeds, less one for each supply, are split over the debts by value. They are
   served from the least to the largest, and the largest gets what is left. The carried word is
   reduced in proportion, rounded up.
5. **Check.** The debts taken may be worth at most 0.995 of the supplies at the full oracle price.
   Otherwise the status is 14.

Without the flag all debts and all supplies that have an LTV are taken. Either way a supply without
an LTV is kept whole.

**A small debt can disappear.** If a debt's share of the proceeds rounds to zero, the plan does not
mention it. `0x3695880` replaces the account's positions with what the plan keeps, so that debt is
then gone, and the liquidator does not take it over. The rows with debts of 1 to 3 show the plan.

The first word of what is taken is its value in wei at that moment, not a part of the carried word.

| Status | Reason |
| --- | --- |
| 0, 11, 15 | borrow-lend is off; the account is the liquidator; it has no row |
| 14 | the debt is below 1,000,000, or the check fails |
| 8 | an LTV above one, or no debt |
| 3, 7, 9 | an amount or a value out of range; no reserve |

| Plan | Contents |
| --- | --- |
| `+0x00`, `+0x18` | lists of the debts and supplies taken: token and wei, rounded down |
| `+0x30` | by token, what is taken of a supply and its price as a double; absent without the flag |
| `+0x50` | the split that `0x3695880` applies |
| `+0x70`, `+0x84` | the account and the flag |

`exchange::liquidation_plan` has this as `plan_liquidation`.

## Method

`verify.py` runs `0x36961e0` from entry to return with the account value, conversions, sorts and map
code below it. Every case runs four times, with accounts, reserves and positions as trees and as
rings; the results must agree. The state may not change, and the live allocations must be those
the plan holds.

Hooks stand in for the allocator, memory copies and comparisons, the report of a saturated sum,
and the hash and probe of the map of caps.

`src/exchange/tests/data/liquidation_plan.tsv` has the 827 rows. The Rust code matches every row in
debug and release builds, the prices bit for bit.

## Negative controls

29 single-byte changes to the target's code each change a row or stop the run. 29 wrong versions of
the Rust source fail the replay test.

## Limits

- The trades made from the plan are in `RE-010-node115-liquidation-trades`. The counters, and the
  time test before the step, are not covered.
- The Rust code does not report saturated sums.
- `verification.json` lists the instructions that no row reached. They are mostly unwinding, the
  freeing of maps after a failure, saturated sums, and tests that repeat an earlier one.
- The fixture's trees hold at most 107 rows.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-liquidation-plan/verify.py
    python3 -m unittest tests.test_node115_liquidation_plan
