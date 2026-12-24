# RE-007 #3916 · What #115's MessagePack reader of `UserStates` builds, written back by its writer

- Component ID: risk (Clearinghouse state). Follow-up to
  [user-states-struct](../RE-007-i3916-user-states-struct-115/) (merged
  PR #18968), which laid the sets and the open-interest map by hand and
  named that as its first limit.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `c68f29399e` (main of 2026-12-24).
- Claim status: observation for the #115 bytes and the interpreted inputs.
  The Python model and the Rust types in `model/` are validated against
  those inputs only. No function body is claimed equal and nothing in
  `src/` changes.
- Scope included: the reader `0x1929ae0..0x192cc37`, the 105 functions
  entered while it runs on these inputs that the earlier packets do not
  list (127,359 bytes; listed with their ends in `verify.py`), and
  instructions `0x448144e..0x44816d9` of the writer
  `0x4481380` run on what the reader returns.
  Excluded: the callers of the reader, its second copy `0x4b21510`, the
  JSON readers, positions, daily volumes and field `l` of a user row. The
  binary was parsed and interpreted, never executed.

Earlier work on the reader, all static:
[owned-tree-map-readers](../RE-009-node115-owned-tree-map-readers/)
compares the body of `0x1929ae0` with a compiled harness (11,968 of 12,631
bytes equal) and names it the MessagePack `any_inner` reader of
`UserStates`; [risk-jump-tables](../RE-007-i3916-risk-jump-tables/) covers
its jump table; [open-orders-1a90990](../RE-006-open-orders-1a90990/) lists
it as the caller of the tracker reader. I found no packet that runs it. What this packet adds: the reader is
run on bytes, and its result is written back by the writer.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-user-states-round-trip-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-user-states-round-trip-115/offline.log -
python3 tests/test_user_states_round_trip_115.py
```

`--target-only` skips the Rust comparison. Needs Python 3 and Rust 1.95.0; no
network. About 20 seconds.

## Method

Each input is given to the reader. If it returns a value, the 0xe8 bytes of
the value are copied to Clearinghouse `+0x60` and the writer's window is run
on them without and with names. The rewrite with names is then read and
written once more.

The inputs: the 70 states of user-states-struct, each with names (as the
writer wrote them, minus the leading name `user_states`) and without; 24
more states with names (members and assets out of order or repeated, a
repeated user, 63 to 200 assets, sets of 11 to 200 members, 40 users); and
12 single user rows without names.

## What #115 does

| Finding | Evidence |
|---|---|
| With names, every accepted input comes back as the model says: 64 byte for byte, 26 in another order | 90 inputs |
| The reader keeps `asset_to_oi_szi` by asset, whatever order the input has | 8 struct states and 6 more; the writer then writes them by asset |
| It keeps up to 64 assets as a ring and builds a tree from 65 | `oi=64` ring, `oi=65` tree of height 1, `oi=200` height 2; `cmp r15,0x40` at `0x2dad5cb`, mutated |
| A repeated asset is refused with `duplicate key`, also when the size is the same | 3 inputs; branch at `0x28140ba`, mutated |
| A repeated user in `user_to_state` is refused with `duplicate key`; users keep the order given | `users,repeat`, `users,unsorted`, `users=40` |
| A repeated member of `users_with_positions` or `ar` is dropped without an error; members are kept in byte order | 4 inputs with repeats or disorder, 8 with 11 to 200 members |
| The writer walks trees the reader built, with inner nodes | sets of 12, 13 and 200 members (heights 1, 1, 2), 65, 66 and 200 assets |
| Reading a rewrite gives the same bytes and the same shape | 160 of 160 |

The last-but-one row replaces the hand-laid leaves of user-states-struct:
there the leaf layout and the sorted order were fixture assumptions; here
the node's own reader builds the trees the writer walks.

### Without names

The writer's form without names is not a form this reader can take back in
general. A user row leaves out fields at their default, so the fields after
them move up.

| Outcome | Inputs | Which |
|---|---|---|
| comes back as the same state | 66 | every row is empty or holds only `u`; 6 of them in the kept order |
| read as another state | 4 | `[[3]]` (`n` = 3) is read as `u` = 3; `[5]` (`r`) as `u` = 5; `[[11,13]]` and `[[11]]` (`S`) as `u` = 11 |
| refused | 12 | texts below |

| Text | Inputs |
|---|---|
| `invalid type: integer \`11\`, expected a map or a sequence of tuples` | 6 |
| `invalid type: integer \`3\`, expected a map or a sequence of tuples` | 2 |
| `invalid type: integer \`5\`, expected struct PositionMap` | 3 |
| `invalid length 4, expected struct PerpData with 5 elements` | 1 (the tracker with resting orders) |

Where `u` is expected the reader takes a list and keeps its first element:
`[[11,13]]` gives `u` = 11. Which code does that was not traced. Harnesses
in this repository type `u` as the tuple struct `Ntli(i64)`
(`RE-004-node115-address-ntl-totals`); under the vendored rmp-serde 1.3.0 a
derived `i64` refuses the list, and so did a derived one-field tuple struct
when I tried it.

## Results

| Measure | Result |
|---|---|
| Inputs | 176 (94 with names, 82 without) |
| With names: accepted inputs equal to the Python model | 90 of 90; the other 4 are the repeated keys, refused as the model says |
| Rewrites read again | 160 of 160 give the same bytes and shape |
| Derived `Deserialize` and `Serialize` with rmp-serde 1.3.0 (`model/`) | agree on 163 of 172 compared: all 92 with names, 71 of 80 without |
| One-byte instruction mutations detected | 5 of 5 |
| Other hasher keys; other fill of two record words | same bytes |
| `tests/test_user_states_round_trip_115.py` | 5 tests |

The 9 inputs where `model/` differs are without names, and in each the
node takes a list for `u` where a derived `i64` refuses it with
`wrong msgpack marker FixArray`. `offline.log` lists them. The 4 inputs
with resting orders in the tracker are not compared in Rust.

Mutations: the short-list marker test in `0x1929ae0`, a byte of the name
`user_to_` in the key matcher `0x27458f0`, the `duplicate key` branch, the
ring limit, and the sign test after `memcmp` of two members in
`0x1a391d0`, the reader of a set. Three change bytes or shape, two stop
the run. Outcomes are in `offline.log`. The check that refuses a repeated
user has no mutation: I did not locate it.

## Modelled, not run

- The reader's record is laid by hand: input pointer and length at `+0x10`
  and `+0x18`, the value 1 at `+0x20` (no marker held), depth 1024 at
  `+0x22`. Words `+0` and `+8` are filled with a marker value; they are not
  written, and another fill gives the same bytes.
- Three sites read the thread-local hasher keys with `fs:` instructions
  the interpreter does not decode (`0x2b4cd24`, `0x2b55196`, `0x2b56761`).
  Each is replaced by a model: the keys are taken as set, loaded, and the
  first one counted up. The branch for keys not yet set is not run. The key
  values are arbitrary.
- `bcmp`, `memcmp` and `memmove` are imports and are modelled, as are the
  allocator and `memcpy` in the earlier packets.
- Copying the returned value to Clearinghouse `+0x60` is done by the
  harness. The #115 code that moves it there was not traced.

## Limits

- The reader `0x1929ae0` and the writer `0x4481380` lie in different parts
  of the image. Which reader copy the node pairs with this writer is not
  established; the round trip shows only that the layouts agree.
- The form `86` with names is what the reader takes back. Whether #115
  writes state files with names was not traced here.
- User rows hold `u`, `n`, `S` and `r` only.
- `model/` types only what the inputs hold and compares bytes and error
  texts, not compiled bodies. Its two collection types were written to the
  observed rules, with the texts `duplicate key` and `a map or a sequence
  of tuples` typed in, so agreement on those refusals is not independent.
  The `PositionMap` text comes from the derive.
- Not run: input cut short, depth used up, unknown names, the map form of
  the open-interest field.
- No progress gate is requested.

Next question: the round trip of a user row with positions, daily volumes
and `l` ([positions](../RE-007-i3916-perp-user-state-positions-115/),
[daily volumes](../RE-007-i3916-perp-user-state-daily-volumes-115/)), where
the reader builds the position tree.
