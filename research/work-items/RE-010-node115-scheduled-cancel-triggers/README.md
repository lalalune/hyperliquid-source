# RE-010 node #115: a due `scheduleCancel` also removes stored trigger orders

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the
target was executed: `tools/x86_115.py` interprets its instructions. Issue #3919
(`exchange`), with `hl-node`; it covers a part of what #18472 asks for.

## Question

[`RE-010-i3929-schedule-cancel`](../RE-010-i3929-schedule-cancel/README.md) said that stored
trigger orders survive a due `scheduleCancel`, because the last argument of `0x2bf9910` is 0 and skips
`0x2d34fc0`. `hl-node` kept them. Is that what #115 does?

## Findings

No. #115 cancels them.

1. `0x2d34fc0` cancels TWAPs, not trigger orders
   ([`RE-001-node115-l1-cancel-routes`](../RE-001-node115-l1-cancel-routes/README.md),
   [`RE-006-i3915-twap-user-cancel`](../RE-006-i3915-twap-user-cancel/README.md)). The argument 0 keeps
   only the TWAPs.
2. `0x22f2000` sweeps each book with `0x23e33b0` in mode 1 (`0x22f20fb`). In that mode `0x23f64c0` selects
   the resting orders of the user and then the orders in the user's off-book map at `+0x20`, which holds
   the stored trigger orders. Mode 0 would leave out the map.
3. `0x23ce3e0` removes each of them. The order and its client-ID entry are gone, and the user's count of
   open orders is one lower. Orders of other users do not change.

`target.txt` has the state before and after five runs. The setup is a resting order (100) and two trigger
orders (101, 102) of A with one client ID, and a trigger order (103) of B.

| run | what is left |
|---|---|
| `expire A`: `0x2bf9910(state, A, 2, _, 15, 0)`, as at `0x2be2411` | 103 |
| `expire A 1`: the last argument is 1 | 103, and `0x2d34fc0` is called once |
| `sweep A 1`: `0x23e33b0` in mode 1 | 103 |
| `sweep A 0`: the same in mode 0 | 101, 102, 103 |
| `expire B` | 100, 101, 102 |

## In `hl-node`

`schedule_cancel::expire` now removes the trigger orders of the user, lowers the count for each (not below 0,
as at `0x23f6743`) and removes the client-ID entry if it names the removed order.
`a_scheduled_cancel_runs_once_in_the_first_period_after_its_time` expected the old behavior and is corrected.

## Method and controls

`cancel_world.py` extends the world of
[`RE-006-i3915-trigger-modify`](../RE-006-i3915-trigger-modify/README.md), whose placements and
trigger orders come from interpreted target code. All code below `0x2bf9910` is interpreted except the
consumers of the event vectors (`0x2419810`, `0x241a3c0`) and `0x2d34fc0`. Hooks count those calls.

`verify.py` changes one byte at `0x22f20fc`, `0x23f64cf` and `0x22f211f`. Each change is detected.
Three faults in the Rust source each fail the test (`offline.log`).

## Limits

- One perpetual market and no spot market. The spot sweep `0x23e3680` ran on no book.
- Linked orders were not run here.
  [`RE-010-i3919-scheduled-cancel-spot-linked`](../RE-010-i3919-scheduled-cancel-spot-linked/README.md) runs them
  together with spot orders.
- `hl-node` cannot place trigger orders in a block yet. They come from a stored state.
- The contents of the events are not compared, only their number. No gate changes.

## Reproduce

```
python3 -B research/work-items/RE-010-node115-scheduled-cancel-triggers/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib scheduled_cancel
```
