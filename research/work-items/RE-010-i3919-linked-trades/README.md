# RE-010 #3919: trades and changes of orders that have a parent, a peer or children

Question: what happens to the links when a linked order trades, wholly or in part, or is changed? `hl-node` refused every
block with an order in a book that has linked orders. Do `exchange` and `hl-node` change the same as the target?

- Component ID: `exchange` (#3919).
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (checked by `verify.py`).
- Source commit: the commit that adds this packet. The rig comes from
  [`RE-010-i3919-scheduled-cancel-spot-linked`](../RE-010-i3919-scheduled-cancel-spot-linked/README.md).
- Claim status: every line of the vectors is observed by interpreting the target bytes with `tools/x86_115.py`. The
  binary is never run.
- Scope included: whole calls of `0x58fc770` (place), `0x555d440` (change) and `0x58e0280` (cancel) on one perpetual book.
- Scope excluded: how a grouped action makes the links, spot books, the second layout (`0x23e4340`). No gate is requested.

## Observations

30 scenarios with 254 operations, 2,541,783 instructions: `src/exchange/tests/data/linked_trades_115.tsv`.

1. **Peer.** If an order trades in full, its peer is cancelled first, with status 11 (`0x58f6498`), then the order itself
   is removed. This is the same if the peer is a stored trigger order. A peer that trades in full in the same sweep is
   not cancelled (`0x58f63f5`).
2. **Part of an order.** No link changes, and the peer stays.
3. **Children.** They stay when their parent trades in full. Their parent is cleared (`0x58e65ee`), and a peer link
   between them stays. The status record of the parent has the number of its open children.
4. **Parent.** An order that trades in full leaves the list of its parent (`0x58e5440..0x58e54ae`).
5. **Cancel after a part traded.** The children go too, with status 2, stored trigger orders among them.
6. **Change.** The new order takes over the parent, the peer and the children that still exist, also if a part of it
   trades at once. If the new order is refused, the old one is gone and so are its children. A child cannot be changed to a
   limit order: status `0x3c`, also with `always`.

## Rust

- `exchange`: a stored trigger order that goes as the peer or child of a resting order now gives its status record. It was
  dropped before. `PerpExecution::linked_statuses` has these with their place among the removals, and
  `PerpExecution::swept` tells how many removals come before the taker is settled.
- `Exchange::detach_modified_perp` and `Exchange::relink_modified_perp` are the two link steps of a change, moved out of
  `modify_perp_limit_with_removals`, so that `hl-node` uses the same code.
- `src/exchange/tests/whole_call_115.rs` replays all 254 operations. Records, states and links are equal.
- `hl-node` runs orders, changes and cancels in a book with linked orders.
  `src/hl-node/src/block_actions/tests/linked_trades.rs` runs one block for each of the 181 operations of the scenarios
  without trigger orders, and loads the stored state after each. Replies, books, balances, positions, margins, recent open
  interest and links are equal.

## Controls

`verify.py` changes one byte of the target at a time. All five changes are detected (`offline.log`). Edited vectors are
detected by both Rust tests.

## Unknowns and limits

- The links are written to memory, not made by a grouped order action. `hl-node` accepts no grouped orders, so its links
  come only from a stored state.
- `hl-node` keeps trigger orders without their links. It still refuses a block that trades in a book, or changes an order,
  with a link to an order that is not in the book.
- `hl-node` compares no event records, only replies and state. The target keeps a row for a reserved margin of zero and the
  ledger of `hl-node` does not; the test ignores such rows.
- One market, cross margin, no builder fees on linked orders.
- No gate changes and no byte window.

## Reproduce

From the repository root, offline, no side effects:

```sh
python3 -B research/work-items/RE-010-i3919-linked-trades/verify.py    # about 15 seconds
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib linked_trades
(cd research/work-items/RE-010-i3919-linked-trades && sha256sum -c MANIFEST.sha256)
```
