# RE-010 #3919 · Does anything in #115 read the resting-margin index in row order?

- Component ID: exchange (`src/exchange/src/perp_rest_risk.rs`,
  `src/node115-leverage-aggregate`), follow-up to
  [perp-rest-risk](../RE-010-node115-exchange-perp-rest-risk/).
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `b68a8502ee` (main, 2026-12-23).
- Claim status: observation for the #115 bytes and the interpreted vectors;
  inference for the identity of the serialized struct (see Evidence).
- Scope included: the field writer `0x4158510` and its callees, run on
  states produced by the rest entry `0x44875a0` and the release entry
  `0x4487db0`. Excluded: the callers of the Clearinghouse writer `0x4481380`,
  what the written bytes are used for, the borrowed-writer copy `0x4145130`,
  the JSON writers, users with a position. The binary was parsed and
  interpreted, never executed.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-open-order-tracker-row-order-115/verify.py \
  | diff -u research/work-items/RE-010-i3919-open-order-tracker-row-order-115/offline.log -
```

Python 3, `tools/x86_115.py`, Rust 1.95.0 with the vendored offline
dependencies. `--target-only` skips the Rust replay. `--save` rewrites
`vectors.tsv` and `records.json`. Build output goes to `work/`.

## Evidence

**Yes.** The MessagePack writer of the field `open_order_tracker.user_to_data`
walks the index row by row and writes each key and value as it comes.

Already established and reused here:
[rmp-open-order-tracker](../RE-002-i3929-rmp-open-order-tracker/) identified
the writer as `collect_seq` over an `IndexMap` with 112-byte buckets (value
at `+0`, hash at `+0x50`, 20-byte address at `+0x58`), the value's fields `e`
(a u64 at `+0x48`, skipped when zero) and `a` (an inner `IndexMap` with
72-byte buckets, skipped when empty), and the inner value's fields `n`, `s`,
`P`, `p`, `l`. [tracker-writers](../RE-006-i3915-tracker-writers/) covers the
one-field `OpenOrderTracker` struct writer. Open PR #16306 traces
`user_to_data` through the JSON sequence paths. None of them ties the field
to the index that the resting-margin update `0x4483bb0` mutates, or replays
a state through the writer.

New here:

1. **The field is the index at clearinghouse `+0xa8`.** In the Clearinghouse
   writer `0x4481380`, after the name `open_order_tracker` (`0x4481621`, 18
   bytes) and the struct name `OpenOrderTracker` (`0x448163f`), the name
   `user_to_data` (`0x4481674`, 12 bytes) is followed by
   `lea rdx,[r15+0xa8]` (`0x448169b`) and `call 0x4158510` (`0x44816a8`).
   That `r15` is the same struct the update receives is an inference from
   shared offsets: the sibling writer `0x4481b40` names `+0x60`
   `user_to_state` (`0x4481c65`, `0x4481c7f`) and `+0x148` `oracle`
   (`0x4481e32`, `0x4481e50`), and the update reads accounts at `+0x60`,
   oracle prices at `+0x148` and this index at `+0xa8`.
2. **The walk.** `0x4158527` loads the row pointer and count from the index
   header. `0x4158600..0x4158628` passes `row+0x58` as key and `row` as value
   to `0x41bea30`, then steps `0x70`. The inner writer `0x41662e0` does the
   same over 72-byte rows with the key at `+0x40` (`0x41663e0`, `0x4166400`).
   No sort and no lookup by key.
3. **Replay.** After every one of 38 calls in seven histories, `0x4158510`
   is interpreted on the live index and its bytes decoded. In all 38 the
   decoded users and assets are exactly the rows as they lie in memory, with
   the values the rows hold, both without and with field names (writer byte
   `+0x1b`). In 25 of the 38 that order is not key order.
4. **Same content, different bytes.** Three histories end with user A
   resting on perpetuals 1, 2 and 9 with identical rows and aggregate:

   | History | Row order | Bytes |
   |---|---|---|
   | rest 1, 2, 9 | 1, 2, 9 | `b401ca4c…` |
   | rest 9, 2, 1 | 9, 2, 1 | `fe6fd50a…` |
   | rest 5, 1, 2, 9, release 5 | 9, 1, 2 | `7140b340…` |

   The third is the [removal](https://github.com/lalalune/hyperliquid-source/pull/17582)
   moving the last row into the gap. Three histories of users A, B and C on
   perpetual 0 give three byte strings in the same way.

Written form, per user: `[ "0x" + 40 hex digits, [e, a] ]`, with `a` a list
of `[asset, [ [bid value, ask value], [bid lots, ask lots], price, leverage ]]`.

## Implementation and comparison

No Rust change. `src/` has no writer of this field, so no Rust output differs
today. The reconstruction keeps the index as `BTreeMap<Address, User>` with
`BTreeMap<u64, Row>` inside. `src/exchange/tests/perp_rest_row_order_115.rs`
replays the seven histories and shows what that means:

- after every call the keyed content equals #115's (user count, row count,
  aggregate, fingerprint in key order): 38 of 38;
- the keyed map's walk equals #115's row order in exactly the 13 states the
  packet marks as key order, and differs in the other 25;
- the three asset histories, and the three user histories, are one keyed
  state each (`assert_eq!` on the maps) while their #115 bytes differ
  pairwise.

A keyed map therefore cannot produce these bytes once a key arrives out of
order or a row is removed. Changing one order mark or one byte string in
`vectors.tsv` fails the matching test.

Controls on the #115 code: 5 one-byte changes (both `0x70` strides, the
`+0x58` key offset, the inner `+0x40` key offset and `0x48` stride) each fail
the decode check or stop the replay.

## Results and limitations

| Measure | Result |
|---|---|
| States written by `0x4158510` and decoded | 38, each with and without field names |
| Bytes follow memory row order | 38 of 38 |
| States not in key order | 25 of 38 |
| Same content, pairwise different bytes | 2 groups of 3 histories |
| Rust keyed content agrees | 38 of 38 |
| Instruction mutations detected | 5 of 5 |

- What consumes these bytes is not traced. This packet says nothing about a
  state hash, a snapshot or a network message.
- `memcpy` (import slot `0x64df508`) is modelled as a byte copy. The output
  buffer is preallocated and the harness checks it never grows, so the
  writer's growth path is not replayed.
- The allocator behind the index is modelled (bump allocation, copying
  reallocation, size-checked free), and the hash seeds are the parent's
  stand-ins. Row order does not depend on the seeds: rows are appended, and a
  removal moves the last row.
- The chains are small so that no erase reaches the zero-source `bsr` case of
  PR #17582; the harness refuses if one does.
- Users have no position, so the size word is zero and field `P` is never
  written here.
- The borrowed-writer copy `0x4145130` (called from `0x4481b40`) is not
  replayed; the earlier packet matched both copies to one source function.
- No progress gate is requested.

Next question: replace the two `BTreeMap`s with a map that keeps insertion
order and removes by swap, and validate it against these 38 byte strings.
