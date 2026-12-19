# RE-006 · Trigger orders through the perpetual `modify` 0x555d440 and the cancel 0x58e0280

- Component ID: `orderbook` (issue 3915, behavior gate: "cancel and modify", trigger orders); the
  operation sits above the book in `exchange` (issue 3919). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 5de5e7f0fb`.
- Claim status: **observation** for the replies, stored-order rows, client-ID entries, open-order
  counts and cancel statuses printed by the interpreted target code; **inference** for names
  (stored order, trigger arm, open-order cap) and for the bytes of the stored row that are not printed.
- Scope: trigger orders (new order kind byte `+9` of the order lane = 0 or 1) through arm X of
  `0x555d440` (lookup `0x58f9900`, removal, placement `0x58fc770` trigger arm), and the cancel
  `0x58e0280` of a stored order. Excluded: trailing orders, linked (TP/SL grouped) orders, builder
  fees, trigger activation, the twin `0x555f0d0`, the CGU-A copy `0x2c26ca0`, the spot arm, and the
  event journals that `0x593a7a0` consumes for `modify`. No gate change.

Before this packet `Exchange::modify_perp_limit` returned `Unsupported` for every trigger order
([`RE-006-i3915-modify-whole-call`](../RE-006-i3915-modify-whole-call/README.md)). This packet runs
the target on trigger orders and implements what it does.

## What runs

`replay_trigger.py` extends the world of the modify packet (same exchange, clearinghouse, book,
accounts and stubs). A `modify` line may carry a trigger order in its TIF field,
`t<trigger>/<market>/<kind>`: the 56-byte order lane then holds the trigger price at `+0` (units
of 10^-8), the market byte at `+8` and the kind at `+9` (2 would be a limit order). `opened U n`
sets a user's open-order count (exchange `+0x968`, 0x60-byte rows, owner `+0x48`, count `+0x28`).

New state lines, after the book's lines:

`trigger <owner> <oid> <side> <limit px> <size|-> <trigger px> <market> <kind> <time ms> <reduce-only> <cloid>`

read from the owner map at book `+0xe8` (0x70-byte records; RE-006-book-peer-links-115), whose
body (`+0x18`) keeps the orders at body `+0x20` as a sorted L1Map ring of 0xe0-byte rows: key oid
at `+0`, then the 0xd8-byte value. The decoder requires value tag 2 at `+0x08` (the shared order
body then starts at `+0x10`, RE-010-node115-exchange-perp-stored-description), a size option tag
below 2 at `+0x10` (size at `+0x18`), no parent, peer or children (`+0x20`, `+0x30`, `+0x50`
zero), the word `0x8000000000000000` at `+0x68`, flags below 2, and the description word at
`+0x58` = `2 + 2*kind + (1 - market)`. Printed: limit price `+0xa0`, time `+0xa8`, reduce-only
`+0xb0`, client ID `+0xb1`/`+0xb2`, side `+0xc2`, trigger price `+0xc8`, market `+0xd0`, kind
`+0xd1`. Rows written later by a ring move carry stale bytes elsewhere (seen at `+0x28`, `+0x38`,
`+0x60`, `+0x78..+0x88`, `+0x88..+0xa0`), so those are not read. The two bytes `56 01` at `+0x88`
are the stack word that `0x58fca2b` stores before calling `0x44e0810`, not a field.

The status record of a cancelled stored order (`0x58e0280`, tag 3) has the condition text at
record `+0x18` instead of `N/A`; its line is the ordinary status line, then `| <text> <trigger
price bits at +0x80>`.

## Results

`trigger_scenarios.py`: 10 directed sequences and 24 random ones (seed `0x7219`): 34 sequences,
530 operations, 324 `modify` calls (210 with a trigger order), 693 stored-order lines, 6 stored
cancel statuses, 2,605,376 interpreted instructions in 299 functions (`records.json`, `replay.log`). The lines are
`src/exchange/tests/data/modify_trigger_115.tsv` (5,834 lines, sha256 `91c4df32…1f37`).

**`Exchange::modify_perp_limit` and the new stored-order code print identical lines for all 530
operations** (`rust_trigger_modify_matches_target_call_for_call`), and the earlier 537 modify and
whole-call vectors still match.

Observed rules (each covered by the vectors):

1. The lookup (`0x58f9900`) searches the book's order IDs first (`0x4ef4010`), then the owner map
   at book `+0xe8` (`0x57f7bd0`, then the owner's orders with `0x57fbf50`). A client ID resolves
   through the book's one tracker, which names resting and stored orders. Another user's stored
   order is not found (`0x3b`).
2. Side and reduce-only must match (`0x58f9eef`, `0x58f9efb`; body `+0xa0`, `+0xb2`).
3. Without `always`: an old order found in the book needs a limit replacement (`0x58f9f4d`), then
   the TIF table at `0x936eb8`; an old stored order needs a trigger replacement (`0x58f9f71`).
   Otherwise `0x3c`. With `always` (`0x58f9f31`) either kind replaces either kind.
4. A trigger order is stored, not booked (`0x58fc931` selects the trigger arm at `0x58fc97e`): the
   open-order cap `0x5495210` refuses it at 1,000 open orders, with or without reduce-only, as
   rejection 24 (`0x3d 24` in `modify`); the refused order still consumes its order ID. Otherwise
   it gets the next order ID and the current time, the owner's open-order count grows by one, no
   margin is reserved (50,000 lots accepted), and the client-ID tracker names it (the newest
   order with a client ID takes the entry; a removal clears the entry only if it names the
   removed order). A reduce-only trigger is stored at its size whatever the position; size 0 is
   kept as an absent size.
5. The removal of an old stored order lowers the open-order count by one before the placement
   (at 1,000 a trigger-for-trigger replacement succeeds).
6. `0x58e0280` cancels a stored order of its owner with code 2 and one status record (no level
   change); the description and condition text are those of
   RE-010-node115-exchange-perp-stored-description ("Take Profit Limit", "Stop Market",
   "Price below 4.9997", ...), here produced by the interpreted target formatter and matched by
   `PerpStoredRemoval::describe` with Rust's `f64` Display.
7. Conversion errors come first as before (`0x63` band against the trigger price, `0x62` zero
   size, `0xc8` trigger price above 10^15 / off tick).

## Controls

- Named jumps (each changes the lines or stops the run when inverted): `0x58f9f4d`, `0x58f9f71`,
  `0x58f9e66`, `0x58f9eb0` (lookup), `0x58fc931`, `0x58fc9f0` (placement trigger arm).
- Sweep: every executed conditional jump of `0x555d440` (19) and `0x58f9900` (30) inverted over
  five probe sequences; per-probe outcomes in `records.json` (`0x555d440`: 5 change lines, 11 only
  stop, 3 unchanged; `0x58f9900`: 19 change, 7 only stop, 4 unchanged, not shown equivalent).
- Rust faults (`faults.sh`, `offline.log`), each fails the test: kinds interchangeable without
  `always` (81 of 530 operations differ), stored orders not looked up (82), tracker not pointed
  at a stored order (180), tracker entry removed when it names a newer order (2), no open-order
  cap (6), refused trigger keeps its ID (6), size option kept for size 0 (13).
- `edited_trigger_vectors_are_detected` edits five committed lines (a `0x3c`, a kind, an absent
  size, a tracker entry, a condition text) and requires exactly that operation to fail.

## Rust changes

- `src/exchange/src/perp_trigger_store.rs` (new): `store_perp_trigger` (cap, ID, row, count,
  tracker), `remove_perp_stored` (count, conditional tracker removal; linked rows refused),
  `perp_stored_order`. Stored orders use the existing `open_orders.perp_stored` map of
  RE-010-node115-exchange-perp-trigger-cleanup (`PerpStoredOrder`, `PerpTriggerRule::Fixed`).
  Assumption: the `tif` field of a stored `InsertOrderRequest` is set to GTC; the target row has
  no TIF and the status prints 5.
- `src/exchange/src/perp_modify.rs`: `perp_modify_target` returns `ModifyOld::{Resting, Stored}`
  and applies rules 1-3; `modify_perp_limit` removes a stored old order and stores a trigger
  replacement (`PerpModified { removed: ModifyRemoved, placed: ModifyPlaced }`). Trailing,
  linked and builder orders still return `Unsupported`.
- `src/node115-orderbook/src/matching.rs`: `Book::track_cloid`, `untrack_cloid`, `cloid_oid`.
- `src/exchange/tests/whole_call_115.rs`: trigger lanes, `opened`, stored cancels, stored-order
  and tracker lines (`cloid_entries`), two tests. The earlier vectors are unchanged.
- Supersedes the interim refusals of #12180 and #12259 on the perpetual arm: their inline test in
  `perp_modify.rs` (a trigger with `always` must leave the old order) contradicts the target and is
  removed; in `tests/modify_target_trigger_always.rs` the perpetual case now expects `Ok(None)`
  with `always` and `0x3b` without (scenario `limit_to_trigger`). The spot arm keeps its refusal.
- `src/hl-node/src/modify.rs`: follows the new return type; its venue keeps no stored orders and
  reports an error for one.
- MANIFEST digests of `RE-006-i3915-modify-whole-call`, `RE-006-node115-whole-match-call` and
  `RE-006-node115-cloid-tracker-restore` updated for the changed source files; their vectors and
  records are unchanged.

## Limits

- One asset on the main DEX, cross margin; no trailing, linked or builder orders; no activation.
- The open-order cap is reached only through `opened` (the count, not 1,000 real orders); the
  volume-based limits of `allows_rest` are not exercised.
- The placement's and removal's event journals of `modify` are not compared.
- Behavioural comparison only; no byte equivalence of any function is claimed.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-trigger-modify
python3 -B $P/verify.py            # replay + named jumps + sweep; vectors and records must not drift
python3 -B $P/verify.py --save     # rewrite vectors, records.json, replay.log
bash $P/faults.sh                  # Rust fault controls (restores the files)
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test modify --test perp_orders
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12; the shared interpreter `tools/x86_115.py` decodes. Nothing is executed natively;
nothing touches the network.
