# RE-010 #3919 · What does the same-size rehash do to the #115 resting-margin index?

- Component ID: exchange (`src/exchange/src/perp_rest_risk.rs`), follow-up to
  [perp-rest-risk](../RE-010-node115-exchange-perp-rest-risk/). PR #17464
  entered this arm from hand-laid tables and could not replay it; PR #17582
  showed how releases produce the DELETED bytes it clears.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `b68a8502ee` (main, 2026-12-23).
- Claim status: observation for the #115 bytes and the interpreted vectors;
  inference for the container type and for the two harness-supplied
  instructions (see Limitations).
- Scope included: the in-place arm of the two rehash functions, `0x3edd8e0`
  (a user's asset rows) and `0x3ee4340` (the users), reached from the rest
  entry `0x44875a0` on states built by that entry and the release entry
  `0x4487db0`. Excluded: the growing arm (PR #17464), tables below 32 slots
  in this arm, allocation failure, users with a position. The binary was
  parsed and interpreted, never executed.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-rest-risk-same-size-rehash-115/verify.py \
  | diff -u research/work-items/RE-010-i3919-rest-risk-same-size-rehash-115/offline.log -
```

Python 3, `tools/x86_115.py`, Rust 1.95.0 with the vendored offline
dependencies. `--target-only` skips the Rust replay. `--save` rewrites
`vectors.tsv` and `records.json`. Build output goes to `work/`.

## Evidence

Both indices are a row vector plus a slot table of control bytes and row
numbers (layout in the parent packet).
[unique-payload-link](../RE-002-node115-indexmap-unique-payload-link/)
matched this container's user insert to indexmap 2.10.0 with hashbrown 0.15.2.

When a new key would take an EMPTY slot and no spare slot is left, the insert
calls the rehash. At `0x3edd92d..0x3edd933` the rehash compares the rows
needed with half the capacity; `jbe` takes the in-place arm when they fit:

| Step | Where (asset index) | Effect |
|---|---|---|
| 1. Convert | `0x3edda30..0x3edda5e`, two 16-byte groups per turn | every full control byte becomes DELETED, every other byte EMPTY |
| 2. Mirror | `0x3edda92`, `memmove` of 16 bytes | the first group is copied behind the last |
| 3. Re-place | `0x3eddb06..0x3eddc91` | each DELETED slot's row number is placed again by the hash stored in its row; a slot whose old and new position share a probe group keeps its place |
| 4. Count | after the loop | spare slots become capacity minus items |

The row vector is not read for anything but the stored hashes and is not
written.

`verify.py` replays four such calls on states the two entries built:

| Index | Slots | Rows | DELETED before | DELETED after | Row numbers that stay | move to an EMPTY slot | swap with another |
|---|---|---|---|---|---|---|---|
| assets | 32 | 11 | 17 | 0 | 11 | 0 | 0 |
| assets | 64 | 24 | 32 | 0 | 21 | 1 | 2 |
| users | 32 | 13 | 15 | 0 | 13 | 0 | 0 |
| users | 64 | 26 | 30 | 0 | 23 | 1 | 2 |

For each, the table after the call is compared with a model written from the
vendored source (`rehash_in_place` and `prepare_rehash_in_place` in
`src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2/src/raw/mod.rs`),
followed by the insert of the new key: every control byte and every row
number is equal, in 4 of 4. The model counts the three ways a row number is
settled, and the verifier requires that the matching #115 arm executed
exactly when the model used it:

| Way | Asset function | User function | Executed |
|---|---|---|---|
| stays in its probe group | `0x3eddae1` | `0x3ee4541` | yes, yes |
| moves to an EMPTY slot | `0x3eddc60` | `0x3ee46c0` | yes, yes |
| swaps with a DELETED slot | `0x3eddc2a` | `0x3ee468a` | yes, yes |

Also checked: same control pointer and slot count, spare slots equal to
capacity minus items, earlier rows byte for byte at the same address, every
key found through the table, no allocator call by the rehash (a new user's
own first table and row are the only allocations in the user cases), and one
16-byte `memmove`.

After the rehash the two asset chains rest two more rows and release one on
the same table; the row, lookup and aggregate checks hold there too.

**Tables of 16 slots or fewer do not get here through releases.** The erase
rule needs 16 non-EMPTY control bytes in a row around the slot to write
DELETED. A table of 16 slots holds at most 14 rows, and smaller tables are
padded with EMPTY bytes, so the run is always shorter. The `assets-4`,
`assets-8` and `assets-16` chains fill such a table (3, 7 and 14 rows) and
empty it in a shuffled order: 24 of 24 releases write EMPTY. With no DELETED
byte, spare slots reach zero only when the table is full, and then the rows
do not fit in half the capacity. The single-group arm at `0x3edda69` (and
`0x3ee44c9`) is therefore not executed in any vector. The two cases where
PR #17464 recorded a stop at `0x3edda69` were hand-laid tables of 8 and 16
slots with no spare slot and few rows; the two entries cannot build those
by resting and releasing. That is replayed for full tables only; for
partly filled ones it follows from the erase rule and is not replayed.

## Implementation and comparison

No Rust change. The reconstruction keeps the two indices as `BTreeMap`s,
which have no slot table. `src/exchange/tests/perp_rest_same_size_rehash_115.rs`
replays the four chains on one `Exchange` each and compares, after every
call, the reply, the user count, the acting user's row count and aggregate,
and an FNV-1a fingerprint of every user and row in key order.

| Chain | Calls | What it covers |
|---|---|---|
| `assets-32` | 59 | 28 rows, 22 released, new rows until the rehash, then 2 more rows and a release |
| `assets-64` | 108 | 56 rows, 40 released, new rows until the rehash, then the same |
| `users-32` | 58 | 28 users, 22 leave, new users until the rehash |
| `users-64` | 107 | 56 users, 40 leave, new users until the rehash |
| `assets-4`, `assets-8`, `assets-16` | 6, 14, 28 | 3, 7 and 14 rows rested and released |

All 380 agree: the rehash changes nothing a keyed map holds. This is
validation only; the test passes on unchanged `main`. Changing one aggregate
or one outcome in `vectors.tsv` fails the matching test.

Controls on the #115 code: 9 one-byte changes each fail a check or stop the
replay. Six are in the asset function (the half-capacity branch, the
two-group step, the mirror offset, the tag shift on the stay path, the tag
shift on the move path, the move-or-swap compare) and three in the user
function (mirror offset, tag shift on both paths). The half-capacity branch
control stops at the first insert into an empty table, so it shows the
branch is live but does not test the decision at a rehash state.

## Results and limitations

| Measure | Result |
|---|---|
| Calls interpreted in #115 | 380 |
| Same-size rehashes replayed | 4 (2 asset index, 2 user index) |
| Table equal to the model of the vendored algorithm | 4 of 4, every control byte and row number |
| Re-place arms executed | 3 of 3 in each function |
| DELETED bytes left | 0 of 94 |
| Rust agrees, whole index in key order | 380 of 380 |
| Instruction mutations detected | 9 of 9 |

- **`pcmpgtb` is supplied by the harness.** `tools/x86_115.py` has no row
  for `66 0f 64 /r`, and 18 packet manifests pin that file, so it is not
  changed here. The harness presents the opcode byte of `pcmpeqb`
  (`66 0f 74 /r`, same operand layout) to the decoder at six listed
  addresses and executes a signed byte-wise greater-than there itself. This
  is the instruction's defined operation, not an assumption about the
  processor. It runs 12 times: 3 at each of the two loop sites of each
  function. Control: with those six run as the equality compare, both
  32-slot chains stop.
- **The road to these states uses the `bsr` model of PR #17582.** Releasing
  most of a full 32- or 64-slot table meets erases with no EMPTY byte before
  the slot: 23 asset erases and 22 user erases here. That model is an
  assumption about the processor, restated in `verify.py`. The rehash itself
  does not execute that instruction.
- `memmove` (import slot `0x64df568`) is modelled as a byte copy; the
  allocator is modelled as in the parent packets.
- Hash seeds are the parent's stand-ins, so slot positions are not the
  node's. New keys are chosen by the harness so that each takes an EMPTY
  slot, which is the quickest road to zero spare slots.
- Not executed: the single-group conversion (`0x3edda69`, `0x3ee44c9`), the
  arms for tables below 16 slots, the half-capacity decision at a state
  where the rows do not fit (that is the growing arm of PR #17464),
  allocation failure and the panic arms.
- Tables above 64 slots are not replayed.
- No progress gate is requested.

Next question: can any call sequence reach the single-group arm, for
example through the shrink or clear paths of the same container?
