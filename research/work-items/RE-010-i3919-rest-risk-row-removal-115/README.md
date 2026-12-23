# RE-010 #3919 · How does #115 remove a row from its resting-margin index?

- Component ID: exchange (`src/exchange/src/perp_rest_risk.rs`), follow-up to
  [release-ledger](../RE-010-node115-exchange-perp-rest-risk/release-ledger/),
  which replayed the release of a user's only row with frees as no-ops and
  left "multiple live assets" open.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `2aa0ce66ab` (main, 2026-12-23).
- Claim status: observation for the #115 bytes and the interpreted vectors;
  inference for the container type (see Evidence), for one instruction's
  behaviour (see Limitations) and for reachability.
- Scope included: the release entry `0x4487db0`, the margin update
  `0x4483bb0` from its all-zero test at `0x4484266` on, the two erase routines
  `0x4718140` (asset row) and `0x4718230` (user row), and the two row moves
  they call, `0x3ec9970` and `0x3ec9730`. Excluded: the cancel and fill
  callers, releases larger than what rests, users with a position, the
  same-size rehash, and any reader that walks the index in order. The binary
  was parsed and interpreted, never executed.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-rest-risk-row-removal-115/verify.py \
  | diff -u research/work-items/RE-010-i3919-rest-risk-row-removal-115/offline.log -
```

Python 3, `tools/x86_115.py`, Rust 1.95.0 with the vendored offline
dependencies. `--target-only` skips the Rust replay. `--save` rewrites
`vectors.tsv` and `records.json`. Build output goes to `work/`.

## Evidence

Clearinghouse `+0xa8` is an index of users. Each 0x70-byte user row starts
with an index of 72-byte asset rows, then the aggregate at `+0x48`, the user
hash at `+0x50` and the address at `+0x58`. Both indices have a row vector
(capacity, pointer, length at `+0x00..+0x10`) and a slot table (control bytes
`+0x18`, slot count minus one `+0x20`, spare slots `+0x28`, items `+0x30`). A
slot holds a row number at `control - 8*(slot+1)`.
[unique-payload-link](../RE-002-node115-indexmap-unique-payload-link/) matched
the user insert of this container to indexmap 2.10.0 with hashbrown 0.15.2.
The four removal functions are tied to that container here only by this
layout and the behaviour below. That behaviour is the one the vendored
sources describe: the control-byte rule in
`src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2/src/raw/mod.rs:3110`
and the swap in `swap_remove_finish`,
`src/node115-risk-spot-hold-release/vendor/indexmap-2.10.0/src/map/core.rs:623`.

When a release leaves a row with both side values and both side quantities
zero (`0x4484266..0x4484277`), `0x4483bb0` calls `0x4718140`. If the user's
aggregate is then zero and its item count at `+0x30` is zero
(`0x4484293..0x44842a6`), it calls `0x4718230` and frees the user's two
allocations.

What a removal does, identical for both indices:

| Step | Where | Effect |
|---|---|---|
| 1. Choose the control byte | `0x4718153..0x47181ab` | Count the bytes that are not EMPTY directly before the slot and from the slot on. Fewer than 16 together: write EMPTY (`0xff`) and add one spare slot. Otherwise write DELETED (`0x80`) and add none. |
| 2. Erase | `0x47181c7..0x47181dc` | The byte and its mirror are written; items minus one. |
| 3. Move the last row | `0x3ec9994..0x3ec9a0a` | The removed row is copied out, the last row is copied over it, length minus one. |
| 4. Renumber | `0x3ec9a0e..0x3ec9acd` | Unless the removed row was the last, the slot holding the old last row number is found by that row's stored hash and rewritten to the gap's number. |

So #115 removes by swapping the last row into the gap: the order of the
remaining rows changes, and nothing is shifted.

133 erases ran: 69 asset rows, 32 users, and the last asset row of each of
those 32 users. Observed in every one of the first 101:

1. The rows after removal are the rows before with the last one in the gap,
   byte for byte. No other row moves.
2. Exactly one control byte and its mirror change. Exactly one slot is
   renumbered, or none when the last row was removed.
3. Vector capacity, vector pointer, control pointer and slot count never
   change. An index that has lost all its rows keeps its storage: the user
   index ends the 28-user chain with 32 slots and capacity 32.
4. The spare-slot count follows the table above: 54 erases wrote EMPTY and
   gained one, 47 wrote DELETED and gained none.
5. Every remaining key is still found through the slot table and the removed
   key is not.
6. The user leaves only with its last row, and the frees are the user's slot
   table (`9n+16` bytes for `n` slots) and row vector (72 bytes per unit of
   capacity), in that order.

The other 32 erases are a leaving user's last asset row. Its table is freed
in the same call, so only the control bytes can be read, from the freed
block: they match the predicted byte in all 32 (EMPTY 31, DELETED 1). The
counters of that index are not observable afterwards.

A release that leaves lots on either side keeps the row and changes nothing
in either slot table (13 of 13).

New rows arriving after removals (the `churn` chain, 8 rows): 5 took a
DELETED slot and used no spare, 2 took an EMPTY slot and one spare. For the
eighth, no spare was left and an EMPTY slot was chosen: the table doubled from
32 to 64 slots and came out with no DELETED byte (30 spare for 26 rows).

## Implementation and comparison

No Rust change. The reconstruction keeps the two indices as `BTreeMap`s.
`src/exchange/tests/perp_rest_row_removal_115.rs` replays four chains on one
`Exchange` each and compares, after every call, the reply, the user count,
the acting user's row count and aggregate, and an FNV-1a fingerprint of every
user and row in key order. It also checks that the row and user counts drop
exactly where #115 erased a slot.

| Chain | Calls | What it covers |
|---|---|---|
| `assets` | 56 | one user rests on 28 perpetuals, then releases each in a shuffled order |
| `users` | 56 | 28 users rest on perpetual 0, then release in a shuffled order |
| `sides` | 38 | two users, bids and asks on shared perpetuals: partial releases, one side released, both |
| `churn` | 72 | 28 rows, 10 released, 8 new rows, then everything released |

All 222 agree. Changing one aggregate or one erase outcome in `vectors.tsv`
fails the matching test.

Controls on the #115 code: 20 one-byte changes to removal instructions (the
preloaded count, the threshold, both control bytes, both counters, the last
row's number, the renumber test, the stored-hash offset, the slot tag, the
renumbered slot, the all-zero test, the user-leaves test, and seven on the
user side) each fail a check or stop the replay. `verify.py` predicts each
erase from the index as it stood before the call and compares. Two of the 20,
the preload bytes at `0x4718189` and `0x4718279`, are detected only through
the modelled instruction described below.

## Results and limitations

| Measure | Result |
|---|---|
| Calls interpreted in #115 | 222 (108 resting orders, 114 releases) |
| Releases that removed a row | 101 (69 asset rows, 32 users with their last row) |
| Releases that kept the row | 13 |
| Erases run | 133: 101 checked in full, 32 by control byte only |
| Control byte written | EMPTY 85, DELETED 48 |
| Rust agrees, whole index in key order | 222 of 222 |
| Instruction mutations detected | 20 of 20 (2 only through the modelled instruction) |
| Erases that needed the modelled instruction | 9 of 133 |

- **One instruction is modelled, not interpreted.** `0x4718186` loads `0x1f`
  into `r11w`; `0x471818b` is `bsr r11w,di`; nothing tests `di` for zero.
  `di` is zero when none of the 16 control bytes before the slot is EMPTY.
  `tools/x86_115.py` stops on a zero-source `bsr`. The harness instead leaves
  `r11w` unchanged, which gives the count 16 and always ends in DELETED. 16
  is what the vendored rule yields for a group with no EMPTY byte
  (`leading_zeros()` of an empty 16-bit mask). That the processor leaves the
  register alone is an assumption, taken from the shape of the code. It
  decides 9 of the 133 erases (4 asset, 5 user), marked `*` in `vectors.tsv`;
  the other 124, including all 32 last-row erases, do not reach the case. The
  user routine has the same pair at `0x4718276`, `0x471827b`.
- Allocation is modelled: a bump allocator, a copying reallocation and a
  size-checked free, bound to relocation slots `0x64df480`, `0x64df588`,
  `0x64df4a0`.
- The panic arms of the two erases (`0x4718204`, `0x4718211`, `0x471821e`;
  `0x47182f4`, `0x4718301`, `0x471830e`) and of the two row moves
  (`0x3ec9b04`, `0x3ec9b0d`; `0x3ec9923`, `0x3ec992f`) are not entered.
- Every release here matches what rests. Releases beyond the resting amount
  are the parent packet's result and are not repeated on a multi-row index.
- The thread-local seed pair is supplied by the harness as in the parent: 123
  and 987, the first raised by one per new user. Real seeds are not known, so
  slot positions, and with them the split between EMPTY and DELETED, are not
  the node's. User numbers for the `users` chain start at 754 because numbers
  0..27 produced only EMPTY erases.
- A release has no order context. `0x4487db0` takes the default leverage from
  the perpetual's margin table, so the Rust state carries the fixture's table
  (id 50, one tier, leverage 25). Without it Rust falls back to 3 and differs
  at the first partial release; that is a fixture requirement, not a
  difference.
- The chains use users with no position.
- Rows keep insertion order with swap-removal in #115 and key order in Rust.
  No reader that depends on the order is identified here, so this is
  recorded, not claimed as a difference.
- A DELETED byte goes away in three ways seen here: a new row takes the slot
  (5 times), the table doubles (once), or the table is freed with its user.
  The same-size rehash is not reached by these chains.
- No progress gate is requested.

Next question: is there a reader of the user or asset index in #115 that
depends on row order, which swap-removal would then make visible?
