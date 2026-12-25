# RE-010 #3919 node #115: a normal cancel follows the links of an order

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the target was executed:
`tools/x86_115.py` interprets its instructions. Issues #3919 (`exchange`) and #18768. Status: every line of
`target.txt` is an observation from such a run.

## Question

`hl-node` refused a block in which a user cancels a resting order with a parent, a peer or children. What does #115 do?

## Findings

20 runs with 34 cancels: ten sets of links, each with perpetual orders (`0x2c31910`) and spot orders (`0x2c31ae0`).

1. The order goes, and with it its children, their children and so on. Children go before their parent.
2. A peer stays. Its link to the order is cleared.
3. A parent stays. The order leaves the parent's list of children.
4. The result of the row is status `0x1a2`, also if children went too. A later cancel of such a child gives `0xc9`
   with reason 0, as for an order that never existed. So does a cancel by another account, which changes nothing.
5. The user's count of open orders goes down by one for each order. The spot balance held by each order is released.

## In `hl-node`

- `perp_ledger::cancel` uses `Exchange::cancel_perp_order`, which follows the links. Spot orders already did so in
  `spot_orders::cancel`.
- `has_unsupported_links` replaces the refusal of all links. A block is still refused before its first row if the
  cancel would meet a stored trigger order of the user, a loop of children, or links in a spot book without its pair.
- `schedule_cancel::expire` skips perpetual orders that went with their parent, as it did for spot orders. It checks
  the block time before the first change again (from `3afc9111b0`).

The test `a_cancel_follows_the_links_as_115_does` replays `target.txt` twice, with order IDs and with client
IDs: 68 cancels. It compares the links, the counts, the holds and the result of each row.

## Method and controls

The orders are placed by interpreted target code in the world of
[`RE-010-i3919-scheduled-cancel-spot-linked`](../RE-010-i3919-scheduled-cancel-spot-linked/README.md). The links are
then written to memory. `verify.py` changes one byte of the target at a time. All five changes are detected. `offline.log`
has them, and faults in the Rust source, one at a time, each with the tests that fail.

## Limits

- The links are written to memory, not made by a grouped order action. `hl-node` accepts no grouped orders, so links
  come only from a stored state.
- No stored trigger order in these runs. `hl-node` keeps trigger orders without their links and refuses such a cancel.
- The contents of the events are not compared, only their number: two for each order and one for the row.
- `modify` and trades of linked orders in `hl-node`: [`RE-010-i3919-linked-trades`](../RE-010-i3919-linked-trades/README.md).
- No gate changes.

## Reproduce

```
python3 -B research/work-items/RE-010-i3919-linked-cancel/verify.py
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --lib cancel
```
