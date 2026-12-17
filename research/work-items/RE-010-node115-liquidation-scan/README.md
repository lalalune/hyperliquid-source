# RE-010 node #115: which borrow-lend accounts are liquidated

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses; offsets are within the exchange state.

## Question

The periodic step `apply_bole_liquidations` in `0x2bdf8f0` asks `0x3698ee0` for a list of
accounts, and ends by setting the byte at `+0x7bd`. Which accounts are listed, and when is the
byte set? Neither was covered before.

## Findings

**The scan** (`0x3698ee0`) values every account with borrow-lend positions and tests it in
`0x3876b80`. The value has three weighted sums of the collateral, with the weights of
`RE-010-node115-backstop-withdrawal`.

| Debt | Result |
| --- | --- |
| up to the second sum | left alone |
| above the second, up to the third | listed; the flag is 1 from a debt of 1,000,000 |
| above the third | listed; the flag is 0 |

- The first sum, weighted with the LTV itself, changes nothing: the code tells accounts on its
  two sides apart, then drops both.
- The flag goes to the planner `0x36961e0`. Reading that, not a run: with 0 it skips the
  calculation at `0x36963b1` and starts from empty lists.
- The liquidator `0xbbbb…bb` is never listed. If its value cannot be computed, the scan still fails.
- A failure ends the scan with the status of the first such account by address, and no account
  is listed. All accounts are valued before that, so a panic in any of them comes first.

**The mark** (`0x2be7db7`) comes after the liquidations. It takes the liquidator's supplies, with or
without an LTV, less its debts.

| Debts less supplies | Byte at `+0x7bd` |
| --- | --- |
| more than the amount at `+0x7b0` | set |
| more than 0.8 of it, up to all of it | stays |
| up to 0.8 of it | cleared |

The factor is applied as a double. If the account cannot be valued, the switch at `+0x7bc` is
cleared and the mark stays. `action-dispatch` already reads `+0x7bd` as the setting that blocks
borrowing and withdrawing.

`0x369d2c0`, the value used by the scan, returned the same as `0x2bbc750` without an excluded
token in all 416 cases of the earlier packet.

`exchange::liquidation_scan` has these as `liquidation_scan` and `mark_liquidator`.

## Method

`verify.py` runs `0x3698ee0` from entry to return, with the account value and the code that
collects, sorts and stores the results. Every case runs four times, with accounts and positions
as trees and as rings; the results must agree. The state may not change, and the live allocations
must be those the result holds. The stretch `0x2be7db7..0x2be7fc5` runs on a frame that holds
only the two pointers it reads.

Hooks stand in for the allocator, memory copies and comparisons, the report of a saturated sum,
and the thread pool. The pool says it has no threads, so a fold is not split, and the two halves
of a ring are folded one after the other.

`src/exchange/tests/data` has the rows: 241 in `liquidation_scan.tsv` and 350 in
`liquidator_short.tsv`. The Rust code matches every row in debug and release builds.

## Negative controls

18 single-byte changes to the target's code each change a row; the first changed row is
recorded. 22 wrong versions of the Rust source fail the replay tests.

## Limits

- The rest of the step is not covered here: the orders made from the plan, the counters, and the
  time test before the step. The planner `0x36961e0` is in `RE-010-node115-liquidation-plan`.
- With threads, the target may split the accounts differently. The results are sorted by address
  afterwards, so the order cannot change them. Which of several panics is reported can change.
- The Rust code does not report saturated sums.
- `verification.json` lists every instruction that no row reached. They are unwinding,
  padding, the freeing of an empty map, bounds on the double in the mark that a signed limit
  cannot reach, the branch to the liquidations inside the stretch at `0x2be7db7`, and in
  `0x369d2c0` mostly the sums that saturate.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-liquidation-scan/verify.py
    python3 -m unittest tests.test_node115_liquidation_scan
