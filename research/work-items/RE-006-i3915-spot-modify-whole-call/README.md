# RE-006 · Whole calls of the spot arm (Y) of the `modify` operation 0x555d440

- Component ID: `orderbook` (issue 3915, behavior gate: "cancel and modify"); the operation
  sits above the book in `exchange` (issue 3919). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 9ec5f3d02e`.
- Claim status: **observation** for the replies and state printed by the interpreted target
  code; **inference** for names (modify, ALO, GTC, client ID, max supply, entry notional).
- Scope: spot arm Y of `0x555d440` (7,297 B) and its lookup `0x58f9270` (1,672 B), run whole
  with every callee interpreted, and a Rust `Exchange::modify_spot_limit` compared with it.
  Excluded: the twin `0x555f0d0` and the CGU-A copy `0x2c26ca0` on the spot arm; linked orders,
  builder fees, trigger orders, outcome pairs; fees (none are charged in this world). No gate
  changes.

[`RE-006-i3915-modify-whole-call`](../RE-006-i3915-modify-whole-call/README.md) ran the perpetual
arm X and stopped short of arm Y: the spot conversion returned `0x6a`. This packet supplies
what arm Y reads and runs it.

## What runs

`replay_spot_modify.py` reuses the spot world of
[`RE-010-node115-spot-whole-call`](../RE-010-node115-spot-whole-call/README.md) (pair 0 = base
token 1 / quote token 0 "USDC", spot users, empty 0x120-byte book, allocator and libc stubs) and
adds only what arm Y reads:

| Field | Value | Evidence |
|---|---|---|
| exchange `+0x3ad8` | `Vec` of spot books `{cap 1, ptr, len 1}` holding the replay's book | `cmp rax, [r15+0x3ae8]` at `0x555d89c`, `add r12, [r15+0x3ae0]` at `0x555d8b6` (`0x120*pair`) (and `0x5af06d0`) |
| exchange `+0x590` = spot clearinghouse (`+0x80`) `+0x510` | ring `{cap, ptr, head, len}` of one `(token 1, 2*10^11)` row | `0x5af1b25..0x5af1b5f`, below |
| exchange `+0x4220` | f64 0.25 (the `band` of `spot_call_115.rs`) | `0x517b63f` loads it into `xmm0` for slot `0x64e6a90` = `0x3c0f840` |

The asset `10000` of the order lane selects arm Y: `0x46aac00` maps `10000 <= asset < 110000`
(`cmp esi, 0x2710` / `cmp esi, 0x1adb0` at `0x46aacdb`/`0x46aace3`) to pair `asset - 10000`, tag 1;
`0x555d491` tests the tag and `0x555d498` requires byte `[exchange+0x42ac] == 0` (else `0x108`).
The order lane is the perpetual one; with price decimals 6 and base size decimals 2, a book price
`p` is the word `p*100` and `l` lots the word `l*10^6` (units of 10^-8).

### Checks reached before the lookup (observed)

- `0x5af1960` (566 B, called at `0x517b12a`) with the spot clearinghouse in RSI: lots 0 -> `0x62`;
  quote halted (slot `0x64e4ec0`) -> `0x75`; reduce-only byte -> `0x103`; user in the set at
  exchange `+0xa18` -> `0x1d`; class checks (`0x64e4ec8`, `0x64e4ed0`) -> `0x195`/`0x193`/`0x192`.
  Then `0x4dc0590(clearinghouse+0x510, &base token)`: a miss gives **`0x6a`** (the stop of the
  earlier packet); a hit loads the u64 value, `0x3c4b1a0` (slot `0x64e4ed8`) scales the lots to
  wei (`10^(8-2)` here), and `amount > value >> 1` (`shr r15` / `cmp rdx, r15` / `ja` at
  `0x5af1b59..0x5af1b5f`) or a scaling failure gives **`0x6b`**. This is the Rust
  `token_to_max_supply` check of `prepare_spot_order` (`wei > max / 2`).
  `0x4dc0590`: capacity word `1<<63` selects a B-tree (root `+8`, height `+0x10`), otherwise a
  ring `{cap, ptr, head, len}` of 16-byte `(key, value)` rows searched by `0x57f47c0`; it returns
  the address of the value.
- `0x3c0f840` (band): `r8` = new price, `r9` = reference price from `0x3c11570` (slot
  `0x64e4e90`, called at `0x517b188` with clearinghouse, pair and the `+0x3ad8` books). With no
  special rows (`+0x210` tree, `+0x60/+0x68` list) the reference is `0x38d2790(book)`: the nonzero
  best prices from `0x46df360` plus the last trade price at book `+0x108`, median
  (`0x452aec0`), or the last price if that is 0. `|new/ref - 1| < band` passes; otherwise
  **`0x63`** with `band * 100` (f64 25.0 = `0x4039000000000000`) at `+8`. With an empty book and
  no trade the reference is 0 and every modify fails here, so each scenario starts with one trade
  at 50000 (IDs 100, 101).

## Result

`spot_modify_scenarios.py`: 12 directed sequences and 20 random ones (seed `0x555e822`): 32
sequences, 435 operations, 211 `modify` calls, 2,463,698 interpreted instructions in 253
functions (`records.json`, `replay.log`). Lines: `src/exchange/tests/data/spot_modify_call_115.tsv`
(4,358 lines, sha256 `38329f9477fed893ae10cb849d3fef1fd9e2d3e788a83177fb0acd98663f90b5`). Replies
of `modify`:

| Reply | Count | Meaning (observed) |
|---|---:|---|
| `0x1a2` | 45 | Ok: old order removed (if any), new order placed |
| `0x3b` | 124 | no order with this ID (or client ID) of this user in the pair's book |
| `0x3c` | 9 | side differs, or (without `always`) TIF is IOC or front-end market |
| `0x3d reason 6` / `8` / `18` | 6 / 6 / 3 | old order removed, placement refused: ALO cross (two price words), IOC without fill, balance too small for the hold |
| `0x3d minimum USDC` | 10 | old order removed, placement below the minimum notional (f64 10.0) |
| `0x62`, `0x63`, `0x6b`, `0x85` | 1, 3, 3, 1 | conversion refused before any lookup: zero lots, band, over half the max supply, liquidation market |

**`Exchange::modify_spot_limit` (new, `src/exchange/src/spot_modify.rs`) prints the same lines for
all 435 operations** (`modify_spot_limit_prints_the_target_lines` in
`src/exchange/tests/spot_modify_call_115.rs`; `place` operations go through `place_spot_limit` as
in `spot_call_115.rs`). It composes existing reconstructions only: `prepare_spot_order`
(written for the CGU-A copy `0x2894fa0`, here matched against the CGU-B conversion `0x517af50`),
the lookup rules of the perpetual arm, `cancel_spot_order` with code 2, `place_spot_limit`, then
`settle_spot_events`.

### Observed rules (target, each covered by the vectors)

1. Conversion first: a conversion error is the result even when the old order does not exist
   (`checks_first`).
2. The old order is looked up in the new order's pair book by order ID with an owner check, or by
   `(user, client ID)`; another user's ID or client ID gives `0x3b`.
3. Side must match (`0x3c`); spot reduce-only is refused earlier by the conversion (`0x103`).
4. Without `always`: ALO stays ALO, GTC becomes ALO (the replacement rests with TIF 0), IOC and
   front-end market give `0x3c`. With `always` the TIF is kept: a GTC that crosses trades, an
   IOC without a fill gives `0x3d 8`, and no old order places without a removal.
5. The removal (`0x58e1f40`, reason 2) releases the old order's hold before the placement; a
   placement refused with `0xc8` leaves it removed and returns `0x3d` with the placement's
   payload moved to `+8`.
6. **Fills placed through `modify` update the participants' entry notionals** (fourth word of a
   spot balance), e.g. `always`: A buys 20,000 lots at 51,000, base entry notional 0 ->
   53,040,000,000 (= (1,020,000,000,000 + 20,000,000,000) x 0.051), B's falls to 48,960,000,000.
   Direct calls of `0x58fe4d0` (the `place` operations here and all of `RE-010-node115-spot-whole-call`)
   leave them 0: the journal is settled by `0x593cad0`, called from `0x5af3990` on the modify path.
   In Rust this is `settle_spot_events` -> `update_spot_cost_basis`, which matches unchanged.

## Controls

- Mutation sweep (`records.json`): every executed conditional jump of `0x555d440` (arm Y and the
  shared entry) and of `0x58f9270` was inverted alone over eight probe sequences. `0x555d440`:
  20 jumps, 7 change lines, 10 stop, 3 unchanged (`0x555e8b6`, `0x555e8c9`, `0x555eb29`).
  `0x58f9270`: 25 jumps, 13 change, 2 stop, 10 unchanged (listed). Unchanged means unobserved by
  these probes, not shown equivalent. Three named jumps must change the lines: `0x555d4a0`
  (`+0x42ac` gate), `0x555e637` (tag 2 skips the removal), `0x555e867` (placement success).
- Rust faults (`faults.sh`, `offline.log`): GTC kept (35 of 435 operations differ), no owner
  check (the test fails: the removal of another user's order errors), side not compared (37),
  journal not settled (17), removal skipped (90), `0xc8` not wrapped as `0x3d` (25). Each fails
  the test; the file is restored after each.
- `edited_spot_modify_vectors_are_detected` edits six committed lines (an entry notional, the TIF
  of a replaced order, a `0x3b`, a `0x3d` reason, a minimum-notional payload, a band payload) and
  requires exactly that operation to fail.

## Limits

- One pair, no fees charged, no builders, linked, trigger or outcome orders, no special
  reference-price rows (`+0x210`, `+0x60/+0x68`), no priority-ALO flag, callback at exchange
  `+0x4278` null. Balances are always in ring form.
- The removal's journal (`0x593cad0` after `0x58e1f40`) and the placement events are compared only
  through their effect on the printed state.
- `0x5af1960`'s class and user-set branches are not varied here (covered statically by
  `RE-010-node115-order-group-admission/spot-*`).
- Behavioural comparison only; no byte equivalence of any function is claimed.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-spot-modify-whole-call
python3 -B $P/verify.py            # replay + mutation sweep; vectors and records must not drift (~2 min)
python3 -B $P/verify.py --save     # rewrite vectors, records.json, replay.log
bash $P/faults.sh                  # Rust fault controls (restores the file)
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test spot_modify_call_115
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12; the shared interpreter `tools/x86_115.py` decodes. Nothing is executed natively;
nothing touches the network.

Next question: run the spot arm of the twin `0x555f0d0` on the `+0xb70` exchange copy (as
`RE-006-i3915-modify-twin-sink` did for arm X) against the same vectors.
