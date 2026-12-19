# RE-006 · Trailing-stop orders: placement 0x5569000 and the trailing arm of activation 0x58f1c20, run whole

- Component ID: `orderbook` (issue 3915, behavior gate: trigger orders). The placement is reached
  from the arm-89 handler `0x514a080` (component `action-dispatch`,
  [`RE-010-node115-trailing-stop-handler`](../RE-010-node115-trailing-stop-handler/README.md)).
  Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 5fa768e091` plus PR #12698. No reference source.
- Claim status: **observation** for every reply, event and state line in `vectors.tsv` (printed by
  the interpreted target), for the call path and for the jump controls. **Inference** for names
  (trailing order, best price, retracement, activation, cap) and for what the status words mean.
- Scope: `0x5569000` (1,397 B FDE) and `0x58f1c20` (9,423 B FDE) as entries, with every callee as
  target code, including the shaper `0x5a21510`, the insertion `0x5919fc0`, the journal `0x593a7a0`,
  the row `0x58ec4f0` and the engine `0x5901dd0`. Excluded: the handler front end (decimal parsing,
  the `1..=50000` fraction range and the `+0xa71` switch belong to the RE-010 packet), the writer of
  the best price after placement, which orders the caller activates and when (`0x54d57b0`, lane
  i3919), and the twins on the `+0xb70` exchange copy (`0x5568a80`, `0x5919780`, `0x58ef750`).
  Rust model: `Exchange::place_perp_trailing` and the trailing arm of
  `Exchange::activate_perp_stored` (below). No byte windows, no gate change.

## Call path (static, target bytes)

- `0x514a080` calls `0x5569000(out, exchange, &user, &request)` at `0x514a9fd`. The request
  (built at `0x514a99a..0x514a9de`) is five words and two bytes: `+0x00` mode, `+0x08` amount,
  `+0x10` asset, `+0x18` size, `+0x20` activation price or 0, `+0x28` sell (the inverted buy bit,
  `xor al, 1` at `0x514a998`) and `+0x29` reduce-only. A reply word `0x1a2` (`0x514aa07`) carries
  the order ID at `+8`.
- `0x5569000` shapes the order with `0x5a21510` (call at `0x5569046`; rule table in
  [`RE-006-order-price-shape-115`](../RE-006-order-price-shape-115/README.md), run there with stubbed
  callees), then inserts it with `0x5919fc0` and flushes the events through `0x593a7a0`
  ([`RE-006-node115-orderbook-perp-rest-match`](../RE-006-node115-orderbook-perp-rest-match/README.md)).
- `0x5919fc0(out, book, asset, &order, &user, exchange)`: book `+0x110` must equal the asset
  (`0x5919fdb`, else `0x67`). The exchange keeps a per-user count map at `+0xa38` (ring form: cap,
  ptr, head, len; 32-byte rows, user at `+0`, count at `+0x18`; `2^63` in the first word selects a
  B-tree, `0x591a033`), a limit at `+0xa60` and a total at `+0xa68`. A user count above 9 gives
  `0xe0` (`0x591a197`/`0x591a19b`), a total not below the limit `0xdf` (`0x591a1bf`/`0x591a1c4`).
  The open-order cap `0x5495210` follows (`0x591a213`), then the order ID from exchange `+0x38`
  (saturating increment at `0x591a24a..0x591a25f`), the status row `0x58ec4f0` (`0x591a2c3`) and
  the owner map store (`0x4dc5eb0`, `0x4dd7010`).
- `0x58f1c20` takes the trailing arm when the stored value tag is not 2 (`jne` at `0x58f203b` to
  `0x58f20e2`): the row `0x58ec4f0` (`0x58f20fc`), then at `0x58f2073` the trigger price from the
  best price (value `+0xd0`). Zero best returns `2^63+3` (`0x58f207d`). Sell is byte `+0xb2 == 1`
  (`0x58f208d`); mode is byte `+0xb8`, amount `+0xc0`.
  - sell, price amount: `best - amount`, must be above zero, else `2^63+3` (`0x58f20a4..0x58f20ae`);
  - buy, price amount: `best + amount`, a carry gives `2^63+3` (`0x58f21f1`/`0x58f21f4`);
  - fraction: `round((amount / -100000.0 + 1.0) * best)` for a sell (`0x58f2253..`), `/ +100000.0`
    for a buy (`0x58f22e1..`), through `round` (slot `0x64e1890`), non-finite and negative to 0,
    at least 1.
  The trigger price then enters the path the market trigger orders take (`0x58f23b1`).

## What runs

`replay_trailing.py` extends the world of
[`RE-006-i3915-trigger-activation`](../RE-006-i3915-trigger-activation/README.md) with three
operations: `trail <user> <mode> <amount> <size> <activation|-> <sell> <reduce>` (calls
`0x5569000`), `cap <n>` (writes exchange `+0xa60`; the world starts at 1000) and
`best <user> <oid> <px>`, which writes value `+0xd0` of a stored trailing order. `best` is a world
input, not a target path (the writer of `+0xd0` after placement is not identified here). The state
lines add each stored trailing order (oid, sell, size, price `+0x90`, stamp `+0x98`, reduce-only,
mode, amount, activation, best; constant words are required, unwritten bytes are not printed),
the total and limit (`trailing-count`) and the per-user counts (`trailing-user`).
`activate` decodes the reply as in the trigger packet, except that an Ok reply ends with the
decoded per-owner map at result `+0x18` (layout of
[`RE-006-i3915-activation-cancel-map`](../RE-006-i3915-activation-cancel-map/README.md)) instead
of the ring head; the ring head is still required to equal the word at result `+0x28`.

`trailing_scenarios.py`: 22 directed sequences and 24 random ones (seed `0x7a12`). Sizes and prices
of `trail` are book units; the oracle is 50000.

## Results

`vectors.tsv`: 46 sequences, 623 operations, 172 placements and 115 activations, in 5,458,908
interpreted instructions in 281 functions (`records.json`, `replay.log`). Placements: 165 accepted,
`0xdf` 2, `0xe0` 1, `0xde` 1, `0xc8` 1, `0x6c` 1, `0x6d` 1. Activations: 47 Ok, 9 `error 5`,
3 `error 19`, 1 `error 0`, 7 price refusals, 5 owner missing, 43 order missing.

Observed rules (each visible in `vectors.tsv`):

1. Placement stores the shaped order in the owner's order map under a new ID (exchange `+0x38`).
   A refused placement takes no ID (`cap`, `shape_refusals`). The value is tag 1, size `+0x08`,
   price `+0x90` (the shaper's limit), stamp `+0x98`, reduce-only `+0xa0`, sell `+0xb2`, mode
   `+0xb8`, amount `+0xc0`, activation `+0xc8` and best `+0xd0`.
2. Best at placement: the oracle (50000) when the order starts immediately (no activation, an
   activation already passed: at or below the oracle for a sell, at or above for a buy), else 0
   (`activation_reached`, `activation_waiting`). This is the shaper's stop-price rule.
3. Each placement adds one to the exchange total, the user's count and the user's open-order count.
   Activation and cancel take one off, and a user count of 0 removes the user's row (`cancel`,
   `cap`). Total at the limit gives `0xdf` (`cap 0` refuses the first order); a user with 10 orders
   gets `0xe0` while another user still places (`per_user`).
4. The book takes a fraction above 50000 (`trail A 0 50001 ...` is accepted; the handler range
   check is not in this path).
5. Activation of an order with best 0 gives `2^63+3` with no events and no state change, like a
   missing order (`activation_waiting`). So do a sell whose amount is not below best and a buy
   whose `best + amount` carries (`px_exhausted`, `px_carry`).
6. Activation recomputes the trigger price from the current best, not from the price stored at
   placement: the closed status (code 3) carries the trailing text
   (`Activation immediate, retracement 2%, best 5.2`) with the trigger at record `+0x80`, and the
   order is inserted at `m` = the trigger times 0.9 (sell, one tick up) or 1.1 (buy), as for a
   market trigger (`best_moved_sell`: stored price 44101, best 52000, trigger 50960, inserted at
   45865; `best_moved_buy`, `best_moved_px`, `waiting_given_best`).
7. The first status keeps the stored price `+0x90`. An unfilled remainder is closed with code 1,
   the inserted price and condition text `Triggered` with trigger price 0.
8. A trailing order cancelled by the reduce-only reconciliation after a position change (code 10)
   leaves the counts too (`random_1`).
9. The price check and its refusal (`price <p> limit <oid> <side>`), reduce-only (`3` then `21`,
   `error 5`), self-trade (`error 19`) and an engine refusal after the status (`px_carry` with a
   trigger near `2^64`: `3` then `17`, `error 0`) behave as for trigger orders. The `error 0` is
   the engine's own price test (`0x5901dd0` at `0x590264b`/`0x59026f9`: above `10^15` or off the
   tick, after its reduce-only test).
10. A mixed book of trigger and trailing orders activates each by its own arm (`mixed_trigger`).

## Controls

- Named jumps (inversion must change the lines or stop the run; a non-jump address fails):
  `0x58f203b` (tag 2), `0x58f207d` (best zero), `0x58f2094` (sell byte), `0x58f209c` (sell mode),
  `0x58f20ae` (sell price above zero), `0x58f21eb` (buy mode), `0x58f21f4` (buy carry),
  `0x591a1c4` (`0xdf`), `0x591a19b` (`0xe0`).
- Sweep: every executed conditional jump of `0x58f1c20`, `0x5919fc0` and `0x5569000`, inverted,
  over twelve probe sequences. `0x58f1c20`: 68 jumps, 28 change lines, 25 only stop the run, 15
  leave every probe unchanged. `0x5919fc0`: 16, 7, 7, 2. `0x5569000`: 9, 3, 5, 1. Every per-jump
  outcome is in `records.json` (`mutations.swept`); the unchanged jumps are listed there and are
  not shown equivalent.

## Rust model

`src/exchange/src/perp_trailing.rs`: `Exchange::place_perp_trailing` (shaper steps from
`RE-006-order-price-shape-115`: reference and best, move and `0xde`, limit price through
`market_bound`, `0x6d`, the available amount `0x6c` through `notional_cap` (shared with
`check_notional`, the `0x3d19870` cap), the minimum value `0xc8` on the limit price moved to the best
bid (sell) or ask (buy) as `0x5aed180` reads them through `0x50eb690`, and the band `0x63`; then the
insertion: `0xe0`, `0xdf`, the open-order cap, a new order ID, the counters). `TrailingCounts` holds
exchange `+0xa38/+0xa60/+0xa68` in `OpenOrderState::perp_trailing`. `activate_perp_stored` takes the
trailing arm (trigger from best by `Retracement::trigger_price`; zero best or zero trigger is
`MissingOrder`) and then the market-trigger path; the engine's price test (reason 0) is added after
the reduce-only test. `remove_perp_stored` and `reconcile_stored_orders` release the counters.
`OrderDescription::TrailingStopMarket` is entry 10 of the kind-name table `0x7cf5b0`
([`RE-006-node115-order-kind-name`](../RE-006-node115-order-kind-name/README.md)).

`src/exchange/tests/whole_call_115.rs` replays `vectors.tsv` (copy:
`src/exchange/tests/data/trailing_115.tsv`): `rust_trailing_matches_target_call_for_call` compares
every line of all 623 operations (0 differ), and `edited_trailing_vectors_are_detected` checks that
eight single-line edits (`0xdf`, the `0x6c` payload, a stored limit price, a waiting order's
`missing 3`, a recomputed trigger, `error 0`, the total and a user count) each make exactly one
operation differ. The place path of the replay now also prints the statuses of stored orders a
position change cancels.

Not modelled: the shaper's user test `0x19c`, reference lookup `0x5aed270`, gate `0x64e5a98` (taken
as not skipping the minimum value) and time test `0x78`; none is reached in the vectors.

## Limits

- One asset, cross margin, oracle 50000, the world's band 0.25. The available amount behind `0x6c`
  is the world's (3e14 here) and is not derived.
- `best` is written directly. The function that moves best (and starts a waiting order) after
  placement is not run, so the behaviour between placement and activation is not covered.
- The placement events go to `0x593a7a0` and are not printed. The twins on the `+0xb70` copy are not
  run.
- Behavioural comparison only. No byte equivalence is claimed.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-trailing-activation
python3 -B $P/verify.py            # vectors + named jumps + sweep; nothing may drift
python3 -B $P/verify.py --save     # rewrite vectors.tsv, records.json, replay.log
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12. The shared interpreter `tools/x86_115.py` decodes. Nothing is executed natively and
nothing touches the network.
