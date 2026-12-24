# RE-007 #3916 · The MessagePack bytes #115 writes for the six fields of `user_states`

- Component ID: risk (Clearinghouse state). Follow-up to
  [open-order-tracker-field](../RE-010-i3919-open-order-tracker-field-115/)
  (merged PR #18915), which ran this struct on empty collections only, and
  to [perp-user-state-rmp](../RE-007-i3916-perp-user-state-rmp-115/) (merged
  PR #18926), which ran the rows of its first field.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `f97f99d79e` (main of 2026-12-24).
- Claim status: observation for the #115 bytes and the interpreted vectors.
  The Python model and the Rust types in `model/` are validated against
  those vectors only. No function body is claimed equal and nothing in
  `src/` changes.
- Scope included: instructions `0x448144e..0x44816d9` of the MessagePack
  Clearinghouse writer `0x4481380`, with every function they enter. Entered
  here beyond the two earlier packets: the address-set writer `0x4152580..0x4152834` and
  its tree step `0x37c5980..0x37c5b96`, the flag writer
  `0x4199740..0x41997b0`, the open-interest writers
  `0x3c6e260..0x3c6e33a`, `0x418c070..0x418c38f` and
  `0x41c02e0..0x41c04f8` with the tree step `0x37c3750..0x37c3960`, and
  the stub `0x44f84f0..0x44f85ad`.
  Excluded: the other eighteen fields of the Clearinghouse, trees of more
  than one node, the JSON writer, every reader. The binary was parsed and
  interpreted, never executed.

Earlier work on the same functions, all static:
[dex-registry-stage-writers](../dex-registry-stage-writers-115/) and
`tools/dex_registry_sub_deployers_115.py` read `0x4152580` as the
address-set writer of other callers, with `0x37c5980` as its step;
[remaining-owners](../RE-002-i11389-remaining-owners/) attributes it to
rmp-serde. `0x3c6e260` is registered as
`node115-i3912-ser-rmp0814-3c6e260`.
[rmp-ring-tree-sequences](../RE-002-node115-rmp-ring-tree-sequences/)
compares the bodies of ten sequence writers over ring-or-tree maps;
`0x418c070` is not among them. `0x44f84f0` is `undecided` in
[vendored-crates-owner-evidence](../RE-001-node115-vendored-crates-owner-evidence/).
What this packet adds: these functions are run from the Clearinghouse
writer, with every field of the struct holding something, and the bytes
are checked.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-user-states-struct-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-user-states-struct-115/offline.log -
python3 tests/test_user_states_struct_115.py
```

`--target-only` skips the Rust comparison. Needs Python 3 and Rust 1.95.0; no
network.

## What #115 writes

Without names the struct is `96` and six values. With names it is
`ab` `user_states` `86` and each name before its value.

| # | Name | Clearinghouse offset | Value |
|---|---|---|---|
| 0 | `user_to_state` | `+0x60` | list of users, as in perp-user-state-rmp |
| 1 | `users_with_positions` | `+0x110` | list of address texts (`0x4152580`) |
| 2 | `check_all_users_for_liquidatables` | `+0x140`, one byte | `c2` or `c3` |
| 3 | `asset_to_oi_szi` | `+0xf0` | list of pairs `92`, asset, size (`0x3c6e260`) |
| 4 | `open_order_tracker` | `+0xa8` | as in open-order-tracker-field |
| 5 | `ar` | `+0x128` | list of address texts (`0x44f84f0`) |

- `0x44f84f0` writes the name `ar` when names are on and then jumps to
  `0x4152580`: `ar` is written by the same function as
  `users_with_positions`.
- A set is three words: root, height, length. Its leaf holds a parent
  pointer at `+0`, keys of 20 bytes from `+8` and its length at `+0xe6`. The
  members come out in slot order as `d9 2a` and `0x` with 40 hex digits; a
  set without members is `90`.
- In a pair of `asset_to_oi_szi` the asset is written as an unsigned and the
  size as a signed integer, each in its shortest form.
- `asset_to_oi_szi` has the two forms of the other maps of this writer: a
  ring of 16-byte rows (asset, size) written from its head in the order the
  rows lie, or, at word `+0xf0` equal to `0x8000000000000000`, a tree
  written in slot order. Its leaf differs from the position leaf: parent at
  `+0`, assets from `+8`, sizes from `+0x60`, length at `+0xba`. The step
  `0x37c3750` returns `leaf+8*i+8` and `leaf+8*i+0x60`.

## Results

| Measure | Result |
|---|---|
| States, each written without and with names | 70 |
| Struct bytes equal the Python model | 70 of 70, both forms |
| Derived `Serialize` with rmp-serde 1.3.0 (`model/`) gives the same bytes | 68 of 68 compared, both forms |
| One-byte instruction mutations detected | 17 of 17 |
| `tests/test_user_states_struct_115.py` | 4 tests |

The states: nothing in any field; each field alone; all six together, with
the open-interest map as a ring and as a tree, and with resting orders in
the tracker; sets of 1, 2, 3 and 11 members; assets and sizes at their
integer boundaries; rings of 2 to 17 rows at several heads and capacities;
trees of 0, 1, 2, 3 and 11 rows.

In the two states with resting orders the tracker's bytes are taken from the
field window of open-order-tracker-field run on the same memory, and the
model checks what stands around them. The Rust comparison leaves those two
out; the tracker's rows are compared by
`src/exchange/tests/perp_rest_index_bytes_115.rs`.

Mutations: both struct headers, four name lengths, the four field
displacements `+0x110`, `+0x140`, `+0xf0` and `+0x128`, the test for a set without a root in `0x4152580`, both bytes of the name in
the stub `0x44f84f0`, the flag byte in `0x4199740`, the tree-or-ring test in
`0x3c6e260`, the first-word test in `0x418c070` and the pair header in
`0x41c02e0`. Outcomes are in `offline.log`.

The model was corrected twice before it agreed. With names it first put the
tracker's name twice, since the field window already starts at that name.
The first open-interest leaf had sizes before assets, as in the position
leaf; reading `0x37c3750` gave the layout above.

## Limits

- All collections are written into the interpreter's memory, except the
  tracker in two states, which the rest calls of the earlier packets build.
  Which #115 functions fill the sets and the open-interest map was not
  traced.
- Leaves are laid in byte order of the addresses and in order of the
  assets. That is an assumption of the fixture: the writers only walk the
  slots, so the order a real tree keeps is not shown here. Trees with inner
  nodes are not run.
- In the rows of `user_to_state` field `l`, positions and daily volumes
  are at their defaults. Positions and daily volumes have writers outside
  this packet's functions. For `l`, the window of the earlier packet
  requires that nothing is allocated and the text of `l` is built in an
  allocated block (inferred; not tried here). Those fields are run in
  perp-user-state-rmp and in PR #18950 and PR #18962.
- The states are not consistent with each other as #115 would keep them:
  the members of `users_with_positions` are unrelated to the rows, one row
  holds a position count of 3 and no position, and the open-interest sizes
  are free numbers.
- The flag byte is 0 or 1 in every state.
- `model/` types only what the vectors hold. It compares bytes, not compiled
  bodies.
- The output buffer never grows and the error exits are not run. Lists of
  65536 or more are not run.
- No progress gate is requested.

Next question: which #115 functions add to and remove from
`users_with_positions` and `asset_to_oi_szi`, so that their row order can
be replayed and not laid by hand.
