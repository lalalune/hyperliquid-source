# RE-006 · Activation of stored (trigger) orders: book function 0x58f1c20 run whole

- Component ID: `orderbook` (issue 3915, behavior gate: trigger orders). The function is called
  per asset by the `exchange` closure `0x5593ec0` (issue 3919 owns that side). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 5de5e7f0fb` plus PR #12339 (twin trigger run). No reference source.
- Claim status: **observation** for every reply, event and state line in `vectors.tsv` (printed by
  the interpreted target), for the call path and for the jump controls. **Inference** for names
  (activation, stored order, slippage price, oracle band) and for the meaning of the error codes
  beyond what the lines show.
- Scope: `0x58f1c20` (9,423 B FDE `0x58f1c20..0x58f40ef`) with every callee as target code, on
  perpetual trigger orders (stored value tag 2). Excluded: the trailing arm (tag other than 2,
  `0x58ec4f0`), the copy `0x58ef750` on the `+0xb70` exchange copy, the caller's choice of which
  orders to activate (`0x54d57b0` / `0x54cfa90`, reached from begin_block step
  `refresh_hip3_stale_mark_pxs` at `0x54b1f18`), the journal `0x593a7a0`, and a Rust model.
  No byte windows, no gate change.

## Call path (static, target bytes)

- `0x5593ec0` (585 B): `0x58f1c20(out, book, &{oid, user}, cap[0x10], cap[0x18], exchange, &events)`
  at `0x5593fe7`, then `0x593a7a0(events, asset, exchange)` at `0x559400b`. It is called at
  `0x54d72b1`, `0x54d76dc` and `0x54d79a2` in `0x54d57b0`. The `+0xb70` copy `0x54cfa90` calls
  `0x58ef750` directly at `0x54d1848`, and begin_block `0x54a9c70` calls it at `0x54b1f18`, after
  the `refresh_hip3_stale_mark_pxs` label (`lea 0x929e1d` at `0x54b1695`).
- `0x58f1c20` looks up the owner at book `+0xe8` (`0x57f7bd0`) and the oid among the owner's stored
  orders (`0x57fbf50`). Tag 2 (`cmp dword [rbp], 2` at `0x58f2037`) leads to `0x58ed0f0`, the
  stored status. It computes a price through `0x5a01110` (tick) and reads the best opposite price
  through `0x50eb690`. It checks the price with `0x4488e00` (slot `0x64e5a70`, call at `0x58f2a0a`)
  and inserts through the engine `0x5901dd0` (call at `0x58f3542`).
- `rcx` is overwritten before any read on these paths (`0x58f1cad` / the call at `0x58f1d83`).
  `r8` is only spilled. The world passes 0 for both.

## What runs

`replay_activate.py` extends the trigger world of
[`RE-006-i3915-trigger-modify`](../RE-006-i3915-trigger-modify/README.md). Stored orders are
created by `modify <user> 999 ... t<trigger>/<market>/<kind> ... 1` (always, no old order), and the
new operation `activate <user> <oid>` calls `0x58f1c20`. Its reply decodes the 0x58-byte result:
Ok (fills Vec at `+0`, a second Vec whose length at `+0x28` is printed, oid at `+0x38`), `2^63`
(placement error, reason at `+8`), `2^63+1` (price refusal: price `+8`, text `+0x10/+0x18`, oid
`+0x20`, side `+0x3c`, and the user at `+0x28` must be the caller's), `2^63+2` / `2^63+3`
(missing). The event records follow with the existing printer. Only tags 2, 3 (closed status) and
the end marker may appear. The state lines come last.

`activation_scenarios.py`: 14 directed sequences and 24 random ones (seed `0x7a11`). Each random
sequence first puts liquidity on both sides.

## Results

`vectors.tsv`: 38 sequences, 526 operations, 92 activations: 33 Ok, 24 `error 5`, 3 `error 19`,
14 price refusals, 3 owner missing and 15 order missing, in 4,516,476 interpreted instructions in
273 functions (`records.json`, `replay.log`). Vectors sha256 `a0e230f7…a5e3`. Activated orders
produce 26 fill lines, and 22 statuses carry the text `Triggered`.

Observed rules (each visible in `vectors.tsv`):

1. A missing owner gives `2^63+2` and a missing oid `2^63+3`, with no events and no state
   change. This includes another user's oid, an activated order and a cancelled order
   (`missing`, `after_cancel`).
2. Price: `m` is the trigger price times 0.9 for a sell or 1.1 for a buy, put on the tick, and a
   sell takes the next strictly higher multiple (trigger 49000 gives 44101; buy 51000 gives 56100).
   `0x50eb690` gives the best opposite price `o`. The checked price is `max(o, m)` for a sell and
   `min(o, m)` for a buy, or `m` with no opposite side. If `0x4488e00` refuses it, the reply is
   `price <p> limit|opp <oid> <side>` and nothing changes (`refused_far`: bid 40000 gives the
   check 44101, refused against oracle 50000). In these vectors every refusal is `limit`.
3. On acceptance the stored order is removed and its status is pushed first: code 3, TIF byte 5,
   the original timestamp, the current time, and the stored condition text (`Price above 4.9`).
4. A limit trigger (market byte 0) is inserted by the engine at its limit price as GTC (book TIF
   2), keeping its oid and client ID (the tracker entry stays), with the current time as its
   timestamp (`limit_sell_cross`: book row `...,2,0,40000`). The remainder rests.
5. A market trigger (market byte 1) is inserted at `m` (sell 49000 gives 4.41, buy 51000 gives
   5.61). An unfilled remainder is closed with code 1 and the stored description, with condition
   text `Triggered` and trigger price 0 (`market_sell`, `market_buy`).
6. `0x58f1c20` pushes no fill records (tags 6/8), no incoming-order record, no end marker and no
   tag 10. Fills appear only in the result's Vec.
7. A reduce-only trigger that would not reduce (flat, or the same side as the position) is
   consumed: status code 3, then status code 21, and the reply is `error 5` (`no_size_no_position`).
8. Matching follows the engine: own resting orders are cancelled with code 9 (`self_trade`), and
   reduce-only stored orders left by a closed position are cancelled with code 10 (`reduce_only`:
   oid 104 `5 10`).

## Controls

- Named jumps (each changes the lines or stops the run when inverted): `0x58f1d8a` (owner found),
  `0x58f1edb` (oid found), `0x58f203b` (tag 2), `0x58f2a12` (price check result). Correction:
  the first version named `0x58f2037`, the `cmp` before the tag-2 `jne`; `inverted()` refused
  it inside the `try` and the refusal counted as a change, so that control was vacuous (see
  [`RE-006-i3915-activation-twin`](../RE-006-i3915-activation-twin/README.md)). It now names
  `0x58f203b`, which changes five of the seven probes, and a non-jump address fails.
- Sweep: every executed conditional jump of `0x58f1c20`, inverted, over seven probe sequences.
  Of 61 jumps, 19 change lines, 27 only stop the run and 15 leave all seven probes unchanged (not
  shown equivalent; listed in `records.json`, `mutations.swept.unchanged`, with every per-jump
  outcome).

## Limits

- One asset, cross margin, oracle 50000. The band of `0x4488e00` is not derived here.
- Trailing stops (`0x58ec4f0`), the twin `0x58ef750`, linked TP/SL groups and builder fees are not
  run. Which orders the caller activates, and when, is not covered.
- No Rust model yet. `Exchange` has no activation, and the book row would need to keep the
  trigger description, because a later close of an activated order prints it with `Triggered`.
- Rust model: `Exchange::activate_perp_stored`, compared with these vectors in
  [`RE-006-i3915-activation-model`](../RE-006-i3915-activation-model/README.md) (526 of 526
  operations; a later close of an activated order prints its description with `Triggered`).
- Behavioural comparison only. No byte equivalence is claimed.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-trigger-activation
python3 -B $P/verify.py            # vectors + named jumps + sweep; nothing may drift
python3 -B $P/verify.py --save     # rewrite vectors.tsv, records.json, replay.log
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12. The shared interpreter `tools/x86_115.py` decodes. Nothing is executed natively and
nothing touches the network.
