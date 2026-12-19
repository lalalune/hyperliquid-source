# RE-006 · Rust model of the activation 0x58f1c20 of stored (trigger) orders

- Component ID: `orderbook` (issue 3915, behavior gate: trigger orders), task RE-006. The model
  lives in the `exchange` crate because the stored orders and the engine glue are there.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 66a9542745` plus PR #12376 (the target vectors). No reference
  source.
- Claim status: **observation** for the 526 target operations the Rust lines are compared with
  (printed by the interpreted target in
  [`RE-006-i3915-trigger-activation`](../RE-006-i3915-trigger-activation/README.md)) and for the
  static facts in `records.json` (`static`). **Inference** for names, for the owner entry
  outliving its orders beyond these vectors, and for the "opp" text, which the vectors never show
  (it follows from the instructions listed below).
- Scope: `Exchange::activate_perp_stored` (`src/exchange/src/perp_activation.rs`) for fixed
  perpetual triggers without links, on one asset. Excluded: trailing orders (`0x58ec4f0`,
  returns `InvalidLayout`), linked TP/SL groups, builder fees, the twin `0x58ef750`, the caller's
  choice of orders (`0x54d57b0`, lane 3919), the journal `0x593a7a0`, and the length of the
  result's second Vec (see Limits). No byte windows, no gate change.

## What the model does (each step shown by the comparison or by the listed bytes)

1. Owner: `Book::has_owner` (new: the user states at book `+0xe8`). An entry is made when an
   order rests (`Book::rest`, `Book::append_resting`) or is stored (`store_perp_trigger`) and is
   never removed. Missing: `MissingOwner` (2^63+2). Missing oid: `MissingOrder` (2^63+3).
2. Slippage price `m = market_bound(trigger, side)`: factors 1.1 (`0x459400`) and 0.9
   (`0x459788`), `f64::round` (`0x64e1890` -> `0x63efe40`), the tick (`0x5a01110`), one tick up
   for a sell only (`inc rdx` at `0x58f2947`, kept by `cmove` at `0x58f2958`).
3. Best opposite `o` (`0x50eb690`); none gives `m`. Checked price: `o` if `o < m` (buy) or
   `o >= m` (sell), else `m` (`0x58f29a4..0x58f29af`). `perp_price_allowed` (`0x4488e00` through
   `0x64e5a70`) refusing it gives `PriceRefused`; the text is "opp" (`0x937fef`) when `o` was
   taken and differs from `m`, else "limit" (`0x937fea`), with length `2*!opp+3` (`0x58f2ac5`).
4. The stored order is removed as by a cancel, with status code 3 (`remove_perp_stored`: open
   count and client-ID entry go; the engine tracks the ID again if the order rests).
5. Reduce-only: the order must close part of the position, else `Rejected` with reason 5 and
   the stored description with status 21. The size is clamped to the position, or is the
   position for an unspecified size.
6. Engine: a GTC order under its own oid at its limit (limit trigger) or at `m` (market
   trigger), timestamp now, through the same steps as an ordinary placement after admission
   (`Exchange::run_perp_entry`, split out of `execute_perp_limit` without change). A refused
   remainder with no fills (reason 19) gives `Rejected` with the unlinked makers.
7. The activated order keeps its trigger description: in its own closing status and, while it
   rests, in `OpenOrderState::perp_triggered`, which `finalize_perp_removals` applies to its
   status when a later order removes it. The test prints such a status with the condition text
   `Triggered` and trigger price 0, as the target does.

## Comparison

`src/exchange/tests/whole_call_115.rs`, test `rust_trigger_activation_matches_target_call_for_call`,
replays `src/exchange/tests/data/activate_trigger_115.tsv` (a byte copy of the target vectors,
sha256 `a0e230f7…a5e3`, checked by `verify.py`): **526 of 526 operations** print the target's
lines (92 activations: 33 Ok, 24 error 5, 3 error 19, 14 price refusals, 3 + 15 missing), with
one mask: the last number of `reply activate ok` (the length at result `+0x28`). Update: the
mask is gone. That word is the ring head of the engine's per-owner map of cancelled makers, and
the test now compares the decoded map with `MatchProgress::removals`
([`RE-006-i3915-activation-cancel-map`](../RE-006-i3915-activation-cancel-map/README.md)).

Controls:
- `edited_activation_vectors_are_detected`: eight single-line edits of the target lines (missing
  2/3, refusal price and text, error 5/19, status 21 and 3, `Triggered` text, rest timestamp) each
  make exactly one operation differ.
- Rust mutations (`verify.py --mutations`, results in `records.json`): seven edits of
  `perp_activation.rs`, each making operations differ (owner lookup 9, market price 53, resting
  description 4, own closing description 18, sell choice 115, reduce-only check 42, text swap 14).
- The other tests of the file (whole-match, modify, trigger-modify vectors) and the crate tests
  still pass after the split of `execute_perp_limit`.

## Limits

- The second Vec of the Ok result has length 3 exactly in the 6 activations that cancel an own
  order (code 9) and 0 otherwise; its element type and meaning are not established, so the field
  is masked, not modelled. Superseded by RE-006-i3915-activation-cancel-map: the field is a ring
  `{cap, ptr, head, len}` of (owner, oids), and the printed 3 is the head, not a length.
- "opp" never occurs in these vectors. One asset, cross margin, oracle 50000, no margin
  shortfall; the checks of 0x5901dd0 not reached here (open-order cap, margin) follow the
  ordinary placement model without separate evidence.
- A cancel of an activated resting order (`cancel_perp_rest`) does not consult
  `perp_triggered` (no such vector); the entry is dropped only when a fill or reconciliation
  removes the order.
- Behavioural comparison only. No byte equivalence is claimed.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-activation-model
python3 -B $P/verify.py                        # static facts, vector copy, recorded results
python3 -B $P/verify.py --cargo --mutations    # + cargo test and the seven Rust mutations
(cd $P && sha256sum -c MANIFEST.sha256)
(cd src/exchange && cargo test --offline --test whole_call_115)
```

Python 3.12 with capstone; Rust from the box toolchain, offline. Nothing is executed natively and
nothing touches the network.
