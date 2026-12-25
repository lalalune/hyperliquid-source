# RE-007 (`#3916`): market liquidations in the risk step `0x2bf2ed0` on node #115

- Component ID: risk
- Target: Linux x86-64 `hl-node` #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Question: which accounts does the step liquidate on the market after auto-deleveraging, which positions does it close and how much
  of each, and where do the backstop's accounts come from?
- Claim status: observations from interpreting the target's bytes; a Rust function compared on every case. Names are inferred,
  except `allowed_liquidators` and `partial_liquidation_cooldown`, which `RE-008-abci-state-fields-115` ties to exchange `+0x41e8` and `+0x37e0`.
- Included: `0x2bf58f1..0x2bf6d66`, the choice of an order's size in `0x2bf8d70`, the scan `0x4479a20`, the margin `0x3beb980`
  and the update of the times `0x447ebf0`, all interpreted, and the same part of the copies `0x54d57b0` (with `0x54dc210`) and
  `0x54cfa90` (with `0x54db9a0`). Excluded: the order itself (`0x23e3f40`, see `RE-014-mid-market-order-builder-115`), its
  settlement `0x276d4d0`, the check of borrow-lend accounts `0x2c38bc0` (see `RE-010-node115-liquidation-step`), the trigger
  orders before this part, byte identity, any network or live state. No progress gate is requested, no byte window registered.

## Reproduce

From the repository root, with the pinned `artifacts/node/115/hl-node` present. The binary is read, never executed.

```sh
python3 research/work-items/RE-007-node115-i3916-market-liquidation/verify.py --twins --controls
CARGO_BUILD_JOBS=4 CARGO_TARGET_DIR=work/target cargo test --offline --locked \
  --manifest-path src/exchange/Cargo.toml --test market_liquidation_115
```

`market.py` runs the function's own prologue up to `0x2bf2f4b` and goes on at `0x2bf58f1`. It sets what the skipped part leaves
there: the DEX, the exchange, the time, `allowed_liquidators` and the set of accounts at `rsp+0x868`. An order is recorded and
then filled at the mark price by the share that the case gives, or refused. A check brings in
the cash that the case gives. `vectors.txt` has 480 lines `name|input|result`.

## Observations

1. **Whom it looks at.** The set at `rsp+0x868` is the one that `0x446c200` got in `r9` (`0x2bf3551`): the accounts below
   maintenance at the new marks, and both sides of every deleveraging trade. Those still below maintenance (requirement 2) are listed
   once, before the first order, by address and then with the cross account before the isolated assets.
2. **Every listed account becomes a candidate for the backstop**, also one that is passed over here. Passed over are the DEX's own
   `0x40..` account on a named DEX and the `allowed_liquidators`.
3. An isolated row closes its position. A cross row closes every cross position with a size, by asset, from a copy made before
   the account's first order: a cross account that is healthy again after one order still gets the others.
4. **Large positions are closed by a fifth.** From a notional of 10^11 (100,000 USDC) at the mark, or 10^10 when the byte at `+0xb9a` is 2 (testnet),
   the size is `0.2 *` the position, rounded towards zero. Below that the order is for all of it.
5. **After a partial order the next is for everything.** The account's time at `+0x68` is set to now after the whole loop. While
   `partial_liquidation_cooldown` has not passed since then, the full position is ordered; when exactly that much has passed, a fifth again.
   Because the time is only written at the end, all large positions of an account are cut to a fifth in the same step. Without
   a cooldown nothing is cut.
6. **The side goes by the cut size, not by the position.** A short of up to four lots that is worth the limit is cut to 0, and the
   call then has the *sell* side with size 0. An isolated row with debt and no size also gives an order of size 0. What `0x23e3f40` does with a size of 0 was
   not looked at.
7. Accounts of mode 4, and of mode 3, are first checked by `0x2c38bc0`, unless bit 0 of `+0x7b8` or `+0x7b9` is set. What the
   check says only changes counters, the set at `+0xb78` and the switch `+0x7bc`. Whether orders follow is decided by the cross margin
   afterwards. Five counters at `+0xb18` and, for each account, at `+0xa0` of its row in `+0x9b0` are kept; they saturate.
8. A refusal in that check switches borrow-lend off for the exchange and raises the alert at `impl_global.rs:662:44`.
9. Both copies give the same 480 results.

## Implementation and comparison

`exchange::market_liquidation::market_liquidations` takes the set that `deleverage_step` now returns as `left`, and returns the
candidates that `named_dex_backstop` takes, so the three parts of the step fit together. `MarketHost` stands for the excluded
callees. `src/exchange/tests/market_liquidation_115.rs` compares every order with position, side and size, the checks, the
candidates, the accounts closed in part, the counters, the switch, the refused set and the clearinghouse: 480 of 480 equal.

Of the first 462 cases the first version of the model differed on 44 (the alert of 8) and then on 16 (the side of 6). The model was
corrected, not the vectors. In those cases no check brought in cash, and a model that ignored the margin after the check passed them; the
18 cases with cash around the missing 2125, and cash in the drawn ones, were added for that.

Controls (`offline.log`):

- Target: every conditional branch that the cases reach is inverted in turn; unmodified bytes notice nothing. In
  `0x2bf58f1..0x2bf6d66` 68 of 72 are noticed. `0x2bf59a5` guards a trace line, `0x2bf665b` and `0x2bf6660` decide what is freed, and `0x2bf6797` is about a
  wrapped ring, which no case has. In `0x2bf8d70` 23 of 29 are noticed. `0x2bf9048`, `0x2bf9074` and `0x2bf907b` find a place in the set of
  accounts closed in part, `0x2bf91ab` and `0x2bf91b5` are clamps that a fifth of a 64-bit size cannot reach, and `0x2bf93c8` frees an error.
- Model: 17 single edits of the Rust function each make the replay fail.

## Limits

- 794 of the 921 instructions of the loop and 321 of the 473 of `0x2bf8d70` are reached. The rest is mostly lazy cells, tracing and unwinding.
- The fill at the mark and the cash from a check are stand-ins. A real one has the book's prices, fees, and linked orders (`RE-010-i3919-linked-cancel`).
- The accounts' positions are in the small form of the map; the B-tree form is not run here.
- Nothing in `src/exchange` calls the function yet: the crate's `Exchange` does not hold a `PerpClearinghouseState`. Next step: an
  adapter between the `PerpDexClearinghouse` row and that type.
