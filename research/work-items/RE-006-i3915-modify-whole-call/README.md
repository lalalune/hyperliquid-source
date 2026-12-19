# RE-006 · Whole calls of the perpetual `modify` operation 0x555d440

- Component ID: `orderbook` (issue 3915, behavior gate: "cancel and modify"); the operation
  sits above the book in `exchange` (issue 3919). Task RE-006.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Reference commit: `origin/main @ 909934a4d3`.
- Claim status: **observation** for the replies and state printed by the interpreted target
  code; **inference** for names (modify, ALO, GTC, client ID) and for what unrecorded bytes mean.
- Scope: perpetual arm X of `0x555d440` (7,297 B) and its lookup `0x58f9900` (1,672 B), run whole
  with every callee interpreted. Excluded: the spot arm Y, the twin `0x555f0d0` and the CGU-A copy
  `0x2c26ca0`; the batch row loop; linked orders, builder fees and trigger orders; the journal that
  `0x593a7a0` consumes. No gate changes.

Earlier packets read this operation statically: [`RE-006-node115-modify-cancel-replace`](../RE-006-node115-modify-cancel-replace/README.md)
(call order, reason 2) and [`RE-010-i3929-modify`](../RE-010-i3929-modify/README.md) (lookup
rules, time-in-force table, `0x3d`), which also wrote `src/hl-node/src/modify.rs`. Nothing ran the
code. This packet runs it.

## What runs

`replay_modify.py` reuses the world of [`RE-006-node115-whole-match-call`](../RE-006-node115-whole-match-call/README.md)
(exchange, clearinghouse, accounts, empty 0x120-byte book, allocator and libc stubs) and adds
only what `0x555d440` reads before the book:

| Field | Value | Evidence |
|---|---|---|
| exchange `+0x3ac0` | `Vec` of one 0x200-byte perp DEX whose book `Vec` (`+0`) holds the replay's book | `0x55e9f00`: `[ex+0x3ac8] + 0x200*dex + 8`, bounds `[ex+0x3ad0]` and DEX `+0x10` |
| exchange `+0x4220` | f64 0.25, the `band` of the Rust `OrderContext` in `whole_call_115.rs` | passed in `xmm0` to slot `0x64e6a88` at `0x517adf5` |

The call is made as the row wrapper `0x52087b0` makes it:
`0x555d440(sret 0x70, exchange, &user[20], &key[24], &order[56], always)`. The key lane holds
byte 0 = 1 and a client ID in bytes 1..17, or the order ID at `+8`. The order lane has the layout
of `perp_ledger::row` (TIF byte 0, `+9` = 2, price and size words at `+16`/`+24` in units of
10^-8, asset `+32`, client ID `+36`, is-buy `+53`, reduce-only `+54`).

`place`, `cancel` and `clock` operations are those of the earlier packet and call `0x58fc770` and
`0x58e0280` directly; `modify` calls `0x555d440`, which reaches `0x58fc770` through `0x5593810` and
`0x559c760`. State persists across a sequence.

`modify_scenarios.py`: 14 directed sequences and 24 random ones (seed `0x555d440`): 38 sequences,
537 operations, 238 `modify` calls, 3,119,390 interpreted instructions in 286 functions
(`records.json`, `replay.log`). Replies of `modify`:

| Reply | Count | Meaning (observed) |
|---|---:|---|
| `0x1a2` | 42 | Ok: old order removed (if any), new order placed |
| `0x3b` | 129 | no order with this ID (or client ID) of this user in the new order's book |
| `0x3c` | 20 | side or reduce-only differ, or (without `always`) TIF is IOC or front-end market |
| `0x3d r` | 43 | old order removed, placement rejected with `0xc8`; `r` = 1 (12), 3 (1), 5 (4), 6 (5), 8 (21) |
| `0x63`, `0xc8`, `0x85` | 2, 1, 1 | conversion `0x517a670` refused the new order, before any lookup |

## What is compared

Each operation prints `reply modify <tag>`, for `0x3d` the word at result `+8` with bit 63
cleared and, for reasons 1 and 6, the f64 bits at `+0x10`; then the state lines of the earlier
packet (book, every level and FIFO with ID, owner, sizes, reduce-only cap, TIF, time, client ID,
priority bid; client-ID map; reduce-only queues; accounts; leverage index; house counters), all
checked against the decoder's invariants (links, totals, free list, ID and client maps). The
lines are `src/exchange/tests/data/modify_call_115.tsv` (5,662 lines).

`Exchange::modify_perp_limit` (new, `src/exchange/src/perp_modify.rs`) is run on the same
operations by `rust_modify_matches_target_call_for_call` in `src/exchange/tests/whole_call_115.rs`.
**All 537 operations print identical lines** on the first run of the reconstruction.

## Observed rules (target, each covered by the vectors)

1. The new order is converted first. A conversion error is the result even when the old order
   does not exist (`checks_first`: `0x63` for oid 999).
2. The old order is looked up in the book of the new order's asset, by order ID with an owner
   check or by `(user, client ID)`. Another user's ID or client ID gives `0x3b`.
3. Side and reduce-only must match, also with `always` (`0x3c`).
4. Without `always`: new TIF ALO stays ALO, GTC becomes ALO (the replaced order rests with TIF 0),
   IOC and front-end market give `0x3c`. Liquidation market (4) is refused earlier by the
   conversion with `0x85`. With `always` the TIF is kept: an IOC replaces and, with no fill, gives
   `0x3d 8`; a GTC that crosses trades (fills, positions, fees and cash are in the vectors).
5. With `always` and no old order the new order is placed without a removal.
6. The removal happens before the placement; a placement rejected with `0xc8` leaves the old order
   removed and returns `0x3d` carrying the placement's payload (reason word at `+8`, the limit or
   bid price bits at `+0x10` for reasons 1 and 6). `RE-010-i3929-modify` did not keep it.
7. The new order gets a new ID and the current time (`clock`); the client ID moves only if
   the new order carries it. A partially filled old order is replaced by the full new size. A
   reduce-only replacement is trimmed and capped like a placement (`reduce_only`).
8. A same-price replacement joins the tail of its level (`same_price`).

## Controls

- Mutation sweep: each executed conditional jump of `0x555d440` and `0x58f9900` was inverted, one
  at a time, over eight probe sequences. `0x555d440`: 20 jumps, 5 change lines, 14 stop the replay,
  1 unchanged (`0x555e07e`). `0x58f9900`: 25 jumps, 13 change, 4 stop, 8 unchanged (listed in
  `records.json`; not shown to be equivalent, only unobserved). Four named jumps must change the
  lines (`0x555d682` refused lookup, `0x555dcc2` no-removal path, `0x555e02f` placement success,
  `0x555e23e` `0xc8` -> `0x3d`).
- Rust faults (`faults.sh`, `offline.log`): keeping GTC (48 of 537 operations differ), no owner
  check (28), no side check (62), `0xc8` not wrapped as `0x3d` (43), failed placement reported as
  `0x3c` (43). Each fails the test; the file is restored after each.
- `edited_modify_vectors_are_detected` edits four committed lines (TIF of a replaced order, a
  `0x3b`, a `0x3d` reason, a next-ID) and requires exactly that operation to fail.

## Rust changes

- `src/exchange/src/perp_modify.rs`: `Exchange::perp_modify_target` (lookup and rules 2-4) and
  `Exchange::modify_perp_limit` (conversion, lookup, `cancel_perp_rest`, `execute_perp_limit` with
  bid 0, `0x3d` wrapping). Linked orders, builder fees and trigger orders return `Unsupported`.
- `src/hl-node/src/modify.rs`: `replace` uses `perp_modify_target` instead of its own copy of the
  rules (same results; its 7 unit tests, `tests/modify.rs` and `tests/perp_orders.rs` pass).
- `RE-006-node115-whole-match-call/MANIFEST.sha256`: new digest of `whole_call_115.rs`, which now
  also holds the `modify` operation and two tests. That packet's vectors are unchanged.

## New observation: the tag 6 tail is not constant

The earlier packet requires the tag 6 fill record to end in a fixed tail. In `fill_event_tail`
(an ALO reduce-only bid of A placed by `modify`, then B's ask fills A's resting bid 103) the
payload holds `0x1f4` (500) as a u32 at `+0x2a0`. Here 500 is both the owner's position after the
fill (-500) and the cap of the reduce-only order. `replay_modify.py` records such tails in
`records.json` (`fill_event_tail_exceptions`) instead of stopping; the printed lines do not
include the bytes. Which field it is remains unknown.

Correction ([`RE-006-i3915-event-record-unwritten`](../RE-006-i3915-event-record-unwritten/README.md)):
it is no field. Payload `+0x29b..+0x2a4` is written in only 29 of 170 tag 6 records; in this one
the producer `0x5b02270` copies dead stack, last written by the engine at `0x5904a7d`. The decoder
of `RE-006-node115-whole-match-call` now checks the tail only to `+0x29b`, so
`fill_event_tail_exceptions` is empty.

## Limits

- One asset on the main DEX, cross margin, mode 0, no builders, linked or trigger orders, no
  priority-ALO flag (`+0xa70` = 0), no callback at exchange `+0x4278` (the dyn hook called with
  `(user, failed)` at `0x555ed85` is null).
- The removal's and the placement's event journals are consumed inside the target (`0x593a7a0`)
  and are not compared.
- Behavioural comparison only; no byte equivalence of any function is claimed.

## Reproduce

```sh
P=research/work-items/RE-006-i3915-modify-whole-call
python3 -B $P/verify.py            # replay + mutation sweep; vectors and records must not drift (~1 min)
python3 -B $P/verify.py --save     # rewrite vectors, records.json, replay.log
bash $P/faults.sh                  # Rust fault controls (restores the file)
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml --test whole_call_115
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --lib --test modify --test perp_orders
(cd $P && sha256sum -c MANIFEST.sha256)
```

Python 3.12, Capstone not required (the shared interpreter `tools/x86_115.py` decodes). Nothing
is executed natively; nothing touches the network.

Next question: run the twin `0x555f0d0` on the `+0xb70` exchange copy (as
`RE-006-node115-engine-copy` did for placement) and the spot arm Y through `0x58fe4d0`.
