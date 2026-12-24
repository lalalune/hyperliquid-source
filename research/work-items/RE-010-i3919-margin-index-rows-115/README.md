# RE-010 #3919 · The Rust resting-margin index keeps #115's row order and writes its bytes

- Component ID: exchange (`src/node115-leverage-aggregate`,
  `src/exchange/src/perp_rest_risk.rs`), follow-up to
  [open-order-tracker-row-order](../RE-010-i3919-open-order-tracker-row-order-115/)
  (PR #17637), which ended with this as its next question.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `c3d51d62be` (main, 2026-12-23).
- Claim status: observation for the #115 bytes and the interpreted vectors;
  the Rust map and writer are validated against those vectors only.
- Scope included: the field writer `0x4158510` and its callees, now with the
  signed-integer writer `0x3d50f20` that field `P` goes through, run on
  states produced by the rest entry `0x44875a0` and the release entry
  `0x4487db0`, and on states with one stored word changed in place.
  Excluded: the Clearinghouse writer `0x4481380` around the field, what the
  bytes are used for, the borrowed-writer copy `0x4145130`, the JSON writers,
  hash values, bucket layout and capacity of the index. The binary was parsed
  and interpreted, never executed.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-margin-index-rows-115/verify.py \
  | diff -u research/work-items/RE-010-i3919-margin-index-rows-115/offline.log -
```

Python 3, `tools/x86_115.py`, Rust 1.95.0 with the vendored offline
dependencies. `--target-only` skips the Rust replay. `--save` rewrites
`vectors.tsv` and `records.json`. Build output goes to `work/`.

## Evidence

Already established: PR #17637 showed that `0x4158510` writes
`open_order_tracker.user_to_data` row by row as the rows lie in memory, for
38 states, and that a keyed map cannot produce those bytes in 25 of them.
PR #17582 showed that a removal moves the last row into the gap. Its replay
excluded users with a position, so field `P` was never written.

New here, from the #115 bytes:

1. **Field `P`.** With a non-zero size word (row `+0x28`), the row is written
   with five fields in the order `n`, `s`, `P`, `p`, `l`; with a zero size it
   has four. `P` goes through `0x3d50f20` (called at `0x4484bb1`), which
   picks the shortest MessagePack integer: one byte from -32 to 127
   (`cmp rdx,-33` at `0x3d50f2c`, `cmp rdx,128` at `0x3d510b4`), `d0` to
   -128, `d1` to -32768, `d2` to -2^31, `d3` below; positive values take the
   unsigned forms `cc`, `cd`, `ce`, `cf`. 21 boundary values are in the
   vectors.
2. **Unsigned words.** Price, leverage, the four side counters, the
   aggregate and the asset key are written in the shortest unsigned form;
   boundary values from 0 to 2^64-1 are in the vectors.
3. **Left-out fields.** `e` is left out when the aggregate is zero, also
   when rows are present. `a` is left out when the inner map's item count
   (`+0x30`) is zero; with both left out the user is written as an empty
   list (`90`) or empty map (`80`). The test reads the item count: with only
   the row count (`+0x10`) zeroed the writer still writes `a`, as an empty
   list, and with only the item count zeroed it leaves `a` out although a
   row is left. Those two half-zeroed states were probed by hand and are not
   in the vectors.

4. **Long lists.** A list of up to 15 users or rows starts with one byte
   (`90`+count); from 16 on it starts with `dc` and a two-byte count. Two
   histories grow one user to 17 rows and the index to 17 users, one resting
   order at a time, so both lists pass 15, 16 and 17.

`vectors.tsv` has 136 states, each with the row order and the bytes without
and with field names:

| History | States | What changes |
|---|---|---|
| the seven of PR #17637 | 38 | rest and release; bytes without names are checked to be identical to that packet's |
| `words` | 64 | three resting orders, then one stored value at a time: 46 row words, 9 asset keys, 5 aggregates, 1 emptied row list |
| `many-rows`, `many-users` | 34 | 17 resting orders each |

The values of `words` are written into the interpreter's memory; no #115
function is claimed to store them.

## Implementation and comparison

`src/node115-leverage-aggregate` gets:

- `RowMap<K, V>` (`row_map.rs`): rows in a `Vec`, plus a sorted table from
  key to row position. A new key becomes the last row; `remove` moves the
  last row into the gap. `rows()` and iteration follow row order, `by_key()`
  follows key order, and equality ignores row order. No hasher and no new
  dependency.
- `write_user_to_data` (`user_to_data.rs`): the field's bytes from the rows.
- `User::assets` is now `RowMap<u64, Row>`, and the index type is
  `Users = RowMap<Address, User>`. `MarginState::leverage_index`,
  `Ledger::leverage_users` and hl-node's `PerpLedger::margin` use it.

`src/exchange/tests/perp_rest_index_bytes_115.rs` replays all 136 states
through `reserve_perp_rest` and `release_perp_rest` (and the same in-place
word changes) and compares after every step:

| Check | Result |
|---|---|
| Rust row order equals #115's | 136 of 136 |
| Rust bytes equal #115's, without names | 136 of 136 |
| Rust bytes equal #115's, with names | 136 of 136 |
| Control: same keys and values in key order give other bytes | in exactly the 57 states #115 does not keep in key order |

Before this change the index was a `BTreeMap`, which is that control.

Controls on the #115 code: 7 one-byte changes in `0x3d50f20` (three range
limits and four markers) each fail the decode check or stop the replay.

Other code that walked the index in key order keeps doing so through
`by_key()`: the fingerprints in four earlier replays
(`perp_rest_row_order_115`, `perp_rest_row_removal_115`,
`perp_rest_index_growth_115`, `perp_rest_same_size_rehash_115`) and the
state dump in `whole_call_115.rs`. Their vectors are unchanged and they
pass. Ten manifest lines that hash a changed file are re-pinned (seven for
`whole_call_115.rs`, two in RE-007-node115-leverage-aggregate-source, one
for `funding/leverage-reset/stale.rs`, whose one `BTreeMap::from` became
`.into()` and whose 24 output lines are the same before and after).

## Results and limitations

| Measure | Result |
|---|---|
| States written by `0x4158510`, each with and without names | 136 |
| Rust row order and both byte strings equal | 136 of 136 |
| Signed-writer functions entered | 6 of 6 |
| Instruction mutations detected | 7 of 7 |
| Exchange and clearinghouse test suites | pass |

- Nothing in `src/` calls `write_user_to_data` yet. The Clearinghouse writer
  `0x4481380` around the field is not reconstructed here.
- #115 has one index at clearinghouse `+0xa8`. The reconstruction still
  splits it into `margin.leverage_index` and `funding.leverage_users`; row
  order across the two is not defined by this change. The replayed paths
  only use the first.
- Row order is validated for the rest and release paths. Other writers of
  the index in `src/` (fills, leverage updates, hl-node's ledger loader)
  now append and swap-remove too, without a #115 replay of their own.
- hl-node was built and its tests run with OpenSSL 3.5.5 headers unpacked
  beside the tree and `CXXFLAGS="-include cstdint"` for the vendored
  RocksDB: 879 tests pass and one fails,
  `evm_rpc_synchronized_ops_w2::full_disk_rlimit_fsize_preserves_prior_checkpoint_and_cleans_staging`,
  which fails the same way on main without this change. hl-node's own
  ledger encoding now lists margin rows in row order; its golden ledger
  test has a single margin user, so it cannot see the order.
- Of the eleven packet comparators that read the index, nine compile
  against the changed library. The verifiers of perp-rest-risk,
  perp-trade-limits, perp-fill-positions and order-consumption were run in
  full and exit 0; the other five were compiled, not run.
- The comparators `RE-010-node115-exchange-perp-release/compare.rs` and
  `RE-010-node115-exchange-perp-ledgers/compare.rs` do not compile on main
  either, with the same errors, unrelated to the index.
- Lists of 65536 or more (`dd`) are not replayed, in #115 or in Rust; the
  Rust writer has that arm from the MessagePack format alone.
- Limits of the earlier packet still hold: modelled allocator and `memcpy`,
  stand-in hash seeds, a preallocated output buffer, small chains.
- No progress gate is requested.

Next question: reconstruct the `OpenOrderTracker` part of the Clearinghouse
writer `0x4481380` so the field is written in place, and decide whether the
two Rust stores can become the one index #115 has.
