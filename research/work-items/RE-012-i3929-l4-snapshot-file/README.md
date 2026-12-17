# RE-012: the file that `compute-l4-snapshots` writes

- Component: `info-api` and `exchange`, integrated in `src/hl-node`; issue #3929 (RR-10).
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Base commit: the parent of the commit that adds this packet.
- Status: static analysis and an implementation for resting perpetual orders. The
  target was not run, so no file of #115 was compared. No gate is requested.

## Question

`save_l4_snapshots.rs` routes the snapshot and sorts its rows, but its row values
were unresolved and the subcommand exited with code 3. What does each row hold?

## Observations

Addresses are ELF virtual addresses. `check.py` tests the ones marked with *.

| Part | Finding | Address |
| --- | --- | --- |
| File | `[name, book]` pairs in an array, two-space indent | `0x258ba80`, `0x5f3cc0` |
| Book | `[first side, second side]`; with triggers, an object with `book_orders` and `untriggered_orders` | `0x22b90d0`, `0x229a790` |
| Sides | Halves at `+0xa8`* and `+0xc8`*. Side 0 has the negated price as key ([ring-append](../RE-006-node115-book-ring-append/README.md), [insert-ring](../RE-006-book-insert-ring-115/README.md)), so bids come first, best price first | `0x23dcd80` |
| Row | The order, or `[user, order]` when users are requested* | `0x22b6220`, `0x22b89c0` |
| Order | 16 keys in the order of `struct Order` in `l4_snapshot.rs` | `0x25dd560` |
| `side` | 1 is `A`*, other values are `B` | `0x26a6c80` |
| `limitPx` | raw / 10^(6 - size decimals)*; more than 6 size decimals panic | `0x23db9b0` |
| `sz`, `origSz` | raw / 10^(size decimals) | `0x23db9b0` |
| Numbers as text | `{:.10}`*, then trailing zeros are removed* except one after the point*; `-0.0` becomes `0.0`* | `0x44a61d0` |
| Resting order | `N/A`* for order types below 2 (`Triggered`* from 2 on), `triggerPx` 0*, not a trigger, not a position TP/SL | `0x23db9b0` |
| `orderType` | Type 0 is `Limit`* | `0x4497070` |
| `tif` | Order `+0x10d`*: `Alo`, `Ioc`, `Gtc`, `FrontendMarket`, `LiquidationMarket`* for 0 to 4, and 5 is `null`* | `0x25da9d0`, `0x260cdc0` |
| User, `cloid` | Lower case hex* after `0x`; an absent `cloid` is `null` | `0x2eabb50`, `0x260da70` |

Two parts were read but are not implemented:

- A plain trigger order (`0x23de9f0`) has the condition `Price above X` or
  `Price below X`, a `null` `tif`, and size 0 for a whole position. Trailing stop
  orders take `0x23ddd90`, which computes their trigger price.
- `children` holds the rows of the child orders that `0x234e5f0` finds.

## Implementation

`src/hl-node/src/l4_snapshot.rs` fills these rows from a checkpoint and uses the
existing `info-api` code for row order and path format. Each listed market has a
pair, with empty sides when it has no orders.

The local book did not keep `tif`. `OrderRecord` has it now, and `ledgers.bin`
stores it in unused bits of the flags byte. Checkpoints without it keep their
bytes and root, and their orders show `null`.

The command exits with 4 and writes nothing if the checkpoint is damaged, if a
book with orders has no market name, if an order has children, if trigger orders
are requested and exist (the local ones do not record their market), and for
`.rmp`, whose layout is not resolved. The status line on stdout is local.

## Checks

`python3 -B research/work-items/RE-012-i3929-l4-snapshot-file/check.py` compares
the anchors with the target and shows that each rejects a changed byte.

`tests/perp_orders.rs` runs the built binary on a checkpoint made by signed
blocks and compares the whole file with text written from the table above. Its
second test covers the refusals, with a changed `ledgers.bin` byte among them.
[offline.log](offline.log) has both results and five deliberate faults in the
code, each caught by a test.
