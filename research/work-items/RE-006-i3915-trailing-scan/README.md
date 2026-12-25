# RE-006 · The stored-order scan 0x591c1e0: trailing best price, stored price and selection, run whole

- Component ID: `orderbook` (issue 3915, behavior gate: trigger orders). The scan is called once per
  book by `0x54d57b0` (component `exchange`, lane i3919 walks it). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ fb4f397ddf`. No reference source.
- Claim status: **observation** for every reply and state line in `vectors.tsv` (printed by the
  interpreted target), for the static writer search, the call path and the jump controls.
  **Inference** for names (scan, best price, trigger price, selection, midpoint) and for what the
  caller does with the result.
- Scope: `0x591c1e0` (3,987 B FDE `0x591c1e0..0x591d173`) as the entry, every callee as target code
  (`0x50eaf10` best bid and ask, `0x4e190a0` owner walk, `0x5a01110` tick, `0x4717440`/`0x3ee6740`
  and `0x455cb20` account and position lookup, `0x53ee570` sort). `sweep` then runs the activation
  `0x58f1c20` of RE-006-i3915-trigger-activation on the selected orders. Excluded: what `0x54d57b0`
  does with the result (its own loop is not run), the twin `0x591b240` (3,987 B, called by the
  `+0xb70` copy `0x54cfa90` at `0x54d1055`), trigger orders with a parent, and the B-tree forms of
  the owner and order maps (the world keeps ring forms). No byte windows, no gate change.

## The writer of best (value +0xd0)

RE-006-i3915-trailing-activation left the writer of a trailing order's best price open. A static scan
of `llvm-objdump -d` (LLVM 18) over `0x5400000..0x5c00000` for 8-byte stores to `[reg + 0xd0]` or
`[reg + 0xd8]` (any base but `rsp`), grouped by FDE, kept functions that also read a byte at
`+0xb2`/`+0xba` and a word at `+0xd0`/`+0xd8`. Two remain, both 3,987 B: `0x591c1e0` (stores at
`0x591c84e` and `0x591c919`) and its twin `0x591b240` (`0x591b8ae`, `0x591b979`). Both use `rbp` as
the value base; a first pass that dropped every `rbp`-based operand (to skip frame slots) found none. `0x54d57b0` calls
`0x591c1e0(out, book, exchange)` at `0x54d6d35` for each 0x120-byte book (`rbx += 0x120` at
`0x54d6d1c`).

## What the function does (target bytes)

- `0x50eaf10` on book `+0xa8` gives best bid and ask; either missing, or a zero midpoint
  `(a & b) + ((a ^ b) >> 1)`, returns `2^63` (`0x591c254`).
- The asset price `px` is word `+0x20` of row `asset % 10000` (stride 0x60, `+0x150`/`+0x158`) of the
  clearinghouse `asset / 10000` at exchange `+0x7c8` (stride 0x510). This is the price the shaper
  `0x5a21510` reads (RE-006-order-price-shape-115).
- Owners are walked from book `+0xe8`, each owner's orders from its body `+0x20` (`0x4e190a0`, ring
  of 0xe0-byte rows or B-tree with 0xd8-byte values).
- Tag 2 (trigger): skipped when value `+0x18` is set (a parent, `0x591c7c2`); selected when
  `px == trigger` or `(trigger < px) != side` for kind byte `+0xc9 == 1`, and `(px < trigger) != side`
  for kind 0 (`0x591c7c8..0x591c8cc`); trigger `+0xc0`, side `+0xba`.
- Tag 1 (trailing): sell byte `+0xb2`, size `+0x08`.
  - Best `+0xd0` zero: activation `+0xc8` zero skips; `px` must reach it (`px == act` or
    `(px < act) != sell`), then, if `px * size` does not overflow and is at most
    `0x1999999999999999` (`0x591c8f8..0x591c913`), best becomes `px` (`0x591c919`). The order is not
    tested further in that pass.
  - Otherwise best becomes `px` when `px == best` or `(px < best) != sell` and the same guard holds
    (`0x591c824..0x591c84e`). The trigger comes from best: `best - amount` (sell, skipped unless
    above zero, `0x591c89c`), `best + amount` (buy, skipped on carry, `0x591c944`) or
    `round((amount / -+100000.0 + 1.0) * best)`, non-finite and negative to 0, at least 1
    (constants `0x458f20` = -100000.0, `0x459510` = 100000.0, `0x4592b0` = 1.0).
  - The stored price `+0x90` is rewritten (`0x591cb6b`) as `round(trigger * 0.9)` for a sell
    (`0x459788`) or `* 1.1` for a buy (`0x459400`), on the tick (`0x5a01110`), one tick up for a
    sell, saturating, at least 1.
  - Selected when `trigger == px` or `(trigger < px) != sell` (`0x591cb72..0x591cb7d`).
- Each selected order gets a sort size (`0x591cb83..0x591cdfc`): its size (0 when absent), or for a
  reduce-only order (value `+0xa0`) the smaller of its size and `|szi|` of the owner's position in
  the asset when the position is long and the order sells or short and it buys, else 0. A missing
  account uses the zero default at `0x64fda80`. Rows of 0x28 bytes (size, oid, owner) are sorted by
  `0x53ee570` (fewer than 21 rows) or slot `0x64e5b30`, then compacted to 0x20 bytes (oid, owner).
- Result: Vec cap, ptr, len, then the midpoint `+0x18`, `px` `+0x20` and the asset `+0x28`.

## What runs

`replay_scan.py` extends the world of
[`RE-006-i3915-trailing-activation`](../RE-006-i3915-trailing-activation/README.md) with `mark <px>`
(writes row `+0x20`), `scan` (calls `0x591c1e0` and prints `reply scan <mid> <px> <asset>
<owner>:<oid> ...` or `reply scan none`, then the state lines, which include each trailing order's
stored price and best) and `sweep` (a scan, then `activate` of each selected order in result order,
each printed as its own `>` operation). `scan_scenarios.py`: 22 directed sequences and 24 random
ones (seed `0x7a13`).

## Results

`vectors.tsv`: 46 sequences, 767 operations, 156 scans (12 none, 88 selected orders) and 43
`activate` operations (42 of them printed by sweeps), in 4,395,297 interpreted instructions in 276
functions (`records.json`, `replay.log`). Vectors sha256 `3dc169c9…f5e4`.

Observed rules (each visible in `vectors.tsv`):

1. A sell's best follows a rising price and a buy's a falling one; the stored price follows the
   trigger (`sell_follows`: best 52000 gives trigger 50960 and stored price 45865; `buy_follows`,
   `px_mode`).
2. A price at the trigger or beyond selects the order on every scan until it is activated
   (`sell_follows` at 50960 and 50959).
3. A waiting order (best 0) gets best on the first scan whose price reaches the activation price,
   and is not selected in that scan even when the price is already beyond the trigger
   (`waiting_sell`, `waiting_buy`, `waiting_jump`).
4. The notional guard leaves best unchanged (`notional_guard`, `waiting_guard`: price 6148914691236518
   with size 300 is refused, 6148914691236517 accepted).
5. A sell whose best does not exceed its price amount, and a buy whose `best + amount` carries, are
   skipped and keep their stored price (`px_exhausted`, `px_carry`; best set with the world's `best`).
6. Without a best bid or ask the scan answers none and changes no order (`one_sided`, `empty`). The
   midpoint rounds down (`empty`: 49996).
7. The result is sorted by size, stably in owner then order-ID order (`order`: `B:105 A:107 C:106
   A:104 C:108` for sizes 300, 300, 600, 900, 1500). A reduce-only order sorts by the position it
   closes, or 0 (`reduce_only`).
8. Trigger orders are selected by kind and side (`triggers`: sell kind 1 at or below the trigger,
   buy kind 1 at or above, the opposite for kind 0).
9. An activated trailing order that rests stays in the trailing counts; the counts drop when the
   resting order is cancelled or filled (`rest_then_cancel`, `rest_then_fill`, `rest_then_partial`,
   `random_17`). Static reading: `0x5913430(exchange, &user, asset, kind)` (586 B) takes one off the
   user's open-order word and, when `kind == 10` (`cmp r12, 0xa` at `0x59134fe`; entry 10 of the
   kind-name table `0x7cf5b0` is Trailing Stop Market), off exchange `+0xa68` (`0x591351b`) and the
   per-user map at `+0xa38`. `0x58e1f40` calls it at `0x58e247c` (kind: the stored value's description
   word) and `0x58e28a9` (a book order's kind); `0x59138d0` is a copy. The rule of
   RE-006-i3915-trailing-activation that activation takes one off was observed only on activations
   that did not rest.

## Controls

- Named jumps (inversion must change the lines or stop the run; a non-jump address fails), listed in
  `verify.py` `NAMED` with the probe and the rule: `0x591c254`, `0x591c7bc`, `0x591c7c2`, `0x591c7dd`,
  `0x591c803`, `0x591c81e`, `0x591c82f`, `0x591c84c`, `0x591c8f2`, `0x591c913`, `0x591c869`,
  `0x591c881`, `0x591c89c`, `0x591c944`, `0x591cb7d`, `0x591cbab`.
- Sweep: every executed conditional jump of `0x591c1e0`, inverted, over 13 probe sequences:
  63 jumps, 39 change lines, 13 only stop the run, 11 leave every probe unchanged (account
  and position lookup branches, the sort-size clamp and the compaction loop). Every per-jump outcome is in `records.json` (`mutations.swept`); the unchanged jumps
  are listed there and are not shown equivalent.

## Rust model

`src/exchange/src/perp_stored_scan.rs`: `Exchange::scan_perp_stored(asset)` returns `None` or
`PerpStoredScan { mid, price, asset, selected }`, moves `best` and rewrites `order.limit_px` of
trailing orders, and sorts the selection as above (`price` is `oracle_prices[asset]`, the
clearinghouse row the shaper also reads). Trailing counts: `TrailingCounts::hold` keeps an activated
trailing order that rests counted (`perp_activation.rs`); `cancel_perp_rest` and
`finalize_perp_removals` release it when the resting order (kind `TrailingStopMarket` in
`perp_triggered`) leaves.

`src/exchange/tests/whole_call_115.rs` replays `vectors.tsv` (copy: `src/exchange/tests/data/scan_115.tsv`):
`rust_scan_matches_target_call_for_call` compares every line of all 809 operations (767 plus the
42 activations sweeps print as operations; 0 differ), and `edited_scan_vectors_are_detected`
checks that seven single-line edits (selection order, a selected order dropped, none, the midpoint,
a moved best, the rewritten stored price, a waiting order's first best) each make exactly one
operation differ. The trailing, activation, modify and trigger replays of the same file still pass.

## Limits

- One asset, cross margin, the world's band 0.25; the activation price check and the engine run as
  in the trigger-activation world.
- Not run: trigger orders with a parent (`0x591c7c2` skips them; no bracket child is created here),
  B-tree forms of the maps, a missing account (default `0x64fda80`), more than 20 selected orders
  (the slot `0x64e5b30` sort), `0x54d57b0`'s use of the result and the twin `0x591b240`.
- `apply_perp_fill` (the single-fill API outside the engine) does not release a resting trailing
  order's count; no vector reaches it.
- Behavioural comparison only. No byte equivalence is claimed.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-trailing-scan
python3 -B $P/verify.py            # vectors + named jumps + sweep; nothing may drift
python3 -B $P/verify.py --save     # rewrite vectors.tsv, records.json, replay.log
(cd $P && sha256sum -c MANIFEST.sha256)
(cd src/exchange && cargo test --offline --test whole_call_115 scan)
```

Python 3.12. The shared interpreter `tools/x86_115.py` decodes. Nothing is executed natively and
nothing touches the network.

## Next question

What `0x54d57b0` does with the per-book results (the 0x30-byte rows it collects after `0x54d6d35`):
whether it activates every selected order in result order through `0x5593ec0`, and how the twin
`0x591b240` on the `+0xb70` copy compares on the same 767 operations.
