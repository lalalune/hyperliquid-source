# RE-010 #3919 node #115: a due `scheduleCancel` cancels spot orders and linked orders

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Issues #3919 (`exchange`)
and #18472. Status: every line of `target.txt` is an observation from such a run.

## Question

`hl-node` refused a block in which a `scheduleCancel` came due for a user with linked orders. Commit `3afc9111b0`
made it cancel spot orders without links, from a reading of the code. What does the whole call do with both?

## Findings

It cancels all of them, and the links make no difference.

1. `0x2be2411` calls `0x2bf9910(state, user, 2, _, 15, 0)`. This first sweeps the perpetual books
   (`0x22f2000`, `0x23e33b0`, `0x23ce3e0`), then the spot books (`0x22f2160`, called at `0x2bf9ce9`). `0x22f2160`
   goes through every spot book and calls `0x23e3680`, which removes each order with `0x23d0600`, reason 15.
2. `0x23d0600` lowers the user's count of open orders and calls `0x3c0daf0`, which releases what the order
   holds. A bid of 15,000 lots at 49,000 held 735,000,000 of token 0. An ask of 40,000 lots held 40,000,000,000
   of token 1. Both holds are 0 afterwards and the totals are the same.
3. Six runs differ only in the links between A's orders: none, parent with children, the same reversed, peers,
   a resting order with a stored trigger order as peer, and parent, child and peer together. The state after the
   call is the same in all six. Nothing of A is left in either market: no resting order, no stored trigger order,
   no client ID. The count is 0.
4. The orders, balances and count of B do not change. When B's time comes (`family: expire B`), A's orders and
   their links stay.

## In `hl-node`

- `schedule_cancel::expire` no longer refuses linked orders. It cancels them like the others. A child that went with
  its parent is skipped.
- A normal cancel of a spot order releases its hold and lowers the count when the pairs of the market are known.
  Until now it left both as they were. Evidence for that path (`0x2c31ae0`):
  [`RE-010-node115-exchange-spot-removal`](../RE-010-node115-exchange-spot-removal/README.md).
- Both use `spot_orders::cancel` (new, from the code of `3afc9111b0`).

The test `a_scheduled_cancel_takes_spot_orders_and_linked_orders` uses the spot orders and balances of `target.txt`.

## Method and controls

`expire_world.py` combines the worlds of [`RE-006-i3915-trigger-modify`](../RE-006-i3915-trigger-modify/README.md)
(perpetual) and [`RE-006-i3915-spot-modify-whole-call`](../RE-006-i3915-spot-modify-whole-call/README.md) (spot). The
orders are placed by interpreted target code. All code below `0x2bf9910` is interpreted except the consumers of the
event vectors (`0x2419810`, `0x241a3c0`) and the TWAP cancels (`0x2d34fc0`, `0x2d34a60`). Calls to these are counted.

`verify.py` changes one byte of the target at a time. Each change is detected.

| address | what it shows |
|---|---|
| `0x23f6af6` | the count goes down with each spot order |
| `0x22f2205` | the spot books are swept |
| `0x22f2261` | the last argument 0 skips the TWAPs |
| `0x3c0db0a` | the side of an order selects the token whose hold is released |

`offline.log` also has faults in the Rust source, one at a time. Each fails a test.

## Limits

- One perpetual market and one spot market. No stored trigger order in the spot market.
- The links are written to memory, not made by a grouped order action.
- The contents of the events are not compared, only their number.
- `hl-node` still refuses the block if the user has spot orders and the state has no spot pairs. A normal cancel of
  a spot order in such a state still leaves the hold as it is.
- A normal cancel of a linked order: [`RE-010-i3919-linked-cancel`](../RE-010-i3919-linked-cancel/README.md).
- `hl-node` does not place spot orders in a block yet. They come from a stored state. No gate changes.

## Reproduce

```
python3 -B research/work-items/RE-010-i3919-scheduled-cancel-spot-linked/verify.py
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --lib cancel
```
