# RE-004 #3908: the orders that disableQuoteToken and freezeUser cancel, run from #115 bytes

- Component ID: `assets` (issue #3908)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (interpreted #115 code) plus a comparison with signed blocks of `hl-node`
- Scope included: `0x2c53550` (`disableQuoteToken`) and `0x2c55040` (`freezeUser`) from entry to return with
  everything they call: the book sweeps `0x23e8450` and `0x23e3680`, the removal `0x23d0600`, the release of
  holds `0x3c0daf0`, and the TWAP cancels `0x2d324a0` and `0x2d34a60` on a table without TWAPs
- Excluded: `0x241a3c0`, which takes the events of a book (only their number is recorded), TWAPs, outcome
  pairs. No gate change, no byte window registered.

[RE-004-i3908-spot-token-switches](../RE-004-i3908-spot-token-switches/README.md) ran both arms with these
calls recorded instead of run. `hl-node` refused a block that disabled a quote token with orders in its pairs.

## Method

[off_world.py](off_world.py) extends the world of
[RE-010-i3919-scheduled-cancel-spot-linked](../RE-010-i3919-scheduled-cancel-spot-linked/README.md) to four
tokens and four pairs: two quoted in token 1, one with token 1 as its base, one without it. The orders are
placed by the target's `0x58fe4d0`. Links between orders are written to memory, as in that packet.
[target.txt](target.txt) has 48 runs, 36 of them random: the state before the call, the reply and the state after it.

## Observations

- `disableQuoteToken` cancels every order in the pairs *quoted* in the token (reason 12, `0x23e87e8`). Orders
  in a pair that has the token as its base stay, with their holds on that token.
- `freezeUser` cancels the orders of that user in the pairs that *list* the token, its base. Orders in pairs
  quoted in the token stay. That is so for a quote token too (`rest, freeze A of 1`).
- Both release the hold of each order, lower the owner's count of open orders by one, remove the client IDs
  and remove the owner's row in the book, also if it had no order left. The last price stays. Balances do not
  change otherwise.
- Links do not change the result (`rest, disable` and `linked, disable`).
- A trigger order for a spot market is refused with `0x104` ("Placing trigger orders", see
  [RE-010-node115-exchange-spot-orders](../RE-010-node115-exchange-spot-orders/README.md) for new orders);
  two runs of the `modify` operation `0x555d440` are at the top of `target.txt`. So a user's trigger orders
  are never in a book that these two arms sweep, although both ask for them (`edx` 1).

## hl-node

- `disableQuoteToken` cancels the orders (`spot_token_actions::cancel_all`) in a signed block.
- `freezeUser` no longer refuses a block if the user has a trigger order. That order stays.
- `engine/deployment_tests/quote_token_cancels.rs` loads the state before each of the 48 calls, applies the
  action in a signed block and compares orders, queues, links, client IDs, last prices, counts, balances,
  quote statuses and freeze sets with the state after the call. All are equal.

## Controls

`verify.py` changes one byte of the target at a time; each of the five changes is noticed. Seven Rust mutations
([mutations.sh](mutations.sh)) each fail a test. Output in [offline.log](offline.log).

## Not established

- Both arms refuse the block in `hl-node` while any TWAP runs: a stored TWAP does not name its market.
  `disableQuoteToken` refuses it too if a pair of the token belongs to an outcome.
- `hl-node` keeps the user's row in the book after a freeze. Only perpetual orders read it.
- The reasons 12 and 16 reach `Exchange::cancel_spot_order`, but `hl-node` keeps nothing that shows them.
- `hl-node` places no spot orders in blocks yet. They come from a stored state.
- The captured binary was not run, and no recorded #115 block was replayed.

```
python3 -B research/work-items/RE-004-i3908-quote-token-cancels/verify.py
python3 -m unittest tests.test_assets_quote_token_cancels_115
cargo +1.95.0 test --offline --manifest-path src/hl-node/Cargo.toml --lib -- quote_token_cancels token_actions
bash research/work-items/RE-004-i3908-quote-token-cancels/mutations.sh
```
