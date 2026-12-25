# RE-010 #3919 node #115: a price update activates linked trigger orders

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Nothing from the target was executed:
`tools/x86_115.py` interprets its instructions. Issue #3919 (`exchange`). Status: every line of the vectors is an
observation from such a run.

## Question

[`RE-010-i3919-perp-price-update`](../RE-010-i3919-perp-price-update/README.md) and
[`RE-010-i3919-set-global`](../RE-010-i3919-set-global/README.md) had no links between orders. A price update selects all
trigger orders before it activates the first one. What happens to a selected order when an earlier activation of the same
update fills or refuses its peer, or fills its parent? Does `exchange` do the same?

## Runs

Whole actions `0x54358a0`, as in `RE-010-i3919-set-global`, on a market where the target has linked the orders with its
own functions `0x58e48e0` (peers) and `0x58edb20` (children), as in
[`RE-006-i3915-linked-orders`](../RE-006-i3915-linked-orders/README.md). There are 40 runs (20 chosen, 20 random) with 160
actions, 2 repeated updates and 97 activations, 6,033,705 instructions.
`src/exchange/tests/data/linked_prices_115.tsv` has the results, fills, published records, state, links and prices.

## Findings

1. A selected order whose peer has filled earlier in the same update is gone when its turn comes. Its activation gives
   "missing" and publishes nothing ("both at once", "position closed by another"). The peer was closed with code 11 by the
   fill.
2. If the first of two peers is refused, it is lost and the other stays, without its link, and is still tried in the same
   update ("one refused"; "both at once, flat": both are refused with reason 5).
3. If the first of two peers only misses the price band, both stay stored and linked, and the next update tries both again
   ("both at once, no fill").
4. In a halted market both peers are lost with reason 23 ("halted"). So is a stored parent, whose closing records have its
   children ("halted parent"). The children stay stored and still name the parent that is gone.
5. Children of a resting parent are not selected while they wait for it. When an activation of another account fills the
   parent, they lose the parent link in that update, but it has made its selection already. The stop order among them
   comes with the next update ("parent filled by an activation").
6. The children of a stored parent keep its ID when the parent has been activated and filled (finding 4 of
   `RE-006-i3915-linked-orders`). The next price update does not select the take-profit order among them, although
   the price, 48400, is below its trigger, 49300 ("stored parent and child").
7. The copies `0x5434da0` and `0x2830710` for the other state layout give the same lines.

## Rust

`exchange` needed no change. `Exchange::set_global` calls the activation of `RE-006-i3915-linked-orders` for each selected
order. `src/exchange/tests/whole_call_115.rs` does the same operations and all are equal. Six edited vectors are detected.

## Controls

`verify.py` changes one byte of the target at a time. Both changes are detected (`offline.log`).

## Limits

- One asset on the main DEX, cross margin, and nobody below the margin. The interpreter stops if a liquidation starts.
- The links are written before the update. The order batch that writes them in the target is not part of these runs.
- `hl-node` still refuses a price update while it has trigger orders.
- No gate changes and no byte window.

## Reproduce

```
python3 -B research/work-items/RE-010-i3919-linked-price-update/verify.py
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
```
