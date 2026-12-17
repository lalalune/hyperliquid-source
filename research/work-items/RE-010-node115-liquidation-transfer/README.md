# RE-010 node #115: what a borrow-lend liquidation moves to the liquidator

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Addresses are ELF
virtual addresses.

## Question

The periodic step in `0x2bdf8f0` calls `0x3695880` at `0x2be91bf` for each account it
liquidates, with the plan that `0x36961e0` made. What does that call change?

## Findings

The plan has a map by token at `+0x50` and the account's address at `+0x70`. A row of the map
splits both sides of a position into what is taken and what is kept:

| Offset | Borrow side | Supply side |
| --- | --- | --- |
| tag | `+0x00` | `+0x28` |
| kept: carried word, shares | `+0x08` | `+0x30` |
| taken: carried word, shares | `+0x18` | `+0x40` |

Tag 0 keeps nothing, tag 1 keeps a part, and tag 2 says nothing about the side.

1. What is taken is added to the position of the liquidator `0xbbbb…bb`. Each word saturates.
2. The account's positions are replaced by what is kept. A token or side that the plan does not
   mention is therefore lost; it is not left as it was.
3. Nothing checks that what is taken and what is kept add up to what the account had.
4. Both accounts get a row if they have none, with an unused rate window (count 0, date word
   `0xf6401a`). The rate window of a row that exists does not change.
5. The first `0x50` bytes of the plan are handed back to the caller as they are.

`exchange::liquidation_transfer` has this as `transfer_positions`.

## Method

`verify.py` runs `0x3695880` from entry to return with all map code below it. Every case runs
four times, with the accounts, positions and the plan as trees and as rings; the results must
agree. Nothing else in the state up to `+0x7c0` and no other account may change. The plan and
the replaced map must be freed, and every other allocation must still be in use.

Hooks stand in for the allocator, memory copies and comparisons, and the report of a saturated
sum.

`src/exchange/tests/data/liquidation_transfer.tsv` has the 229 rows. The Rust code matches every
row in debug and release builds.

## Negative controls

15 single-byte changes to the target's code each change a row or stop the run. 13 wrong versions of
the Rust source fail the replay test.

## Limits

- The planner `0x36961e0` does leave a debt out when its share of the proceeds is zero. See
  `RE-010-node115-liquidation-plan`.
- The Rust code does not report saturated sums, and leaves the rate window to
  `action-dispatch`, which already has the same default.
- `verification.json` lists the instructions that no row reached. They are unwinding and padding.
- No machine code was matched, so no gate, byte count or progress figure changes.

## Replay

    python3 research/work-items/RE-010-node115-liquidation-transfer/verify.py
    python3 -m unittest tests.test_node115_liquidation_transfer
