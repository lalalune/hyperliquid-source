# RE-007 #3916 · The MessagePack bytes #115 writes for the positions of a `user_to_state` row

- Component ID: risk (Clearinghouse state). Follow-up to
  [perp-user-state-rmp](../RE-007-i3916-perp-user-state-rmp-115/) (merged
  PR #18926), which left rows with positions as its next question.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `0f34c79143` (main of 2026-12-24).
- Claim status: observation for the #115 bytes and the interpreted vectors.
  The Python model and the Rust types in `model/` are validated against
  those vectors only. No function body is claimed equal and nothing in
  `src/` changes.
- Scope included: field `p` of the row value written by `0x3bea4b0`: the
  struct writer `0x42065d0..0x4206905`, the list writer
  `0x4133590..0x41338cf`, the pair writer `0x41c3b90..0x41c3dd3`, the
  position writer `0x448a480..0x448aa2b`, the leverage writer
  `0x4209d60..0x420a0cd` and the tree step `0x37c5ba0..0x37c5dc4`.
  Excluded: trees of more than one node, daily volumes (`D`), the JSON
  twins, every reader. The binary was parsed and interpreted, never
  executed.

Earlier work on the same functions: the bodies of `0x448a480` and
`0x4209d60` are compared with compiled Rust in
[agy-risk-position-b1](../RE-007-node115-agy-risk-position-b1/) and
[harness-rematch-map-writers](../RE-002-node115-harness-rematch-map-writers/).
Their source leaves `l` out at cross 20 and `M` out at table 20; the bytes
here agree with that. This packet does not repeat the body comparison. New
here are the struct writer, the walk of both forms and the bytes of whole
rows. `0x42065d0` is `undecided` in
[vendored-crates-owner-evidence](../RE-001-node115-vendored-crates-owner-evidence/),
and no packet README on main names `0x4133590`.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-perp-user-state-positions-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-perp-user-state-positions-115/offline.log -
```

`--target-only` skips the Rust comparison. Needs Python 3 and Rust 1.95.0; no
network.

## What #115 writes

Row words `+0x00..+0x18` hold the positions and `+0x20` a count. `0x42065d0`
writes them as a struct of two fields:

| Field | Written as | Left out when |
|---|---|---|
| `p` | list of pairs `92`, key, position | there are no positions, in either form |
| `n` | the count word, shortest unsigned integer | zero |

The whole struct is field `p` of the row and is left out when both are left
out. The count is written as stored: it is not derived from the list.

The positions lie in one of two forms, told apart by word `+0x00`:

| Word `+0x00` | Form | Order written |
|---|---|---|
| `0x8000000000000000` | tree: root at `+0x08`, height at `+0x10`, length at `+0x18` | key order (slot order of the leaf) |
| anything else | ring of 72-byte rows: capacity at `+0x00`, rows at `+0x08`, head at `+0x10`, length at `+0x18` | from the head, wrapping at the capacity |

A ring is written in the order its rows lie, whatever their keys. The same
rows give different bytes as a ring and as a tree when the ring is not in key
order (`u,p,r ring` and `u,p,r tree` in the vectors).

A position is 64 bytes, after the 8-byte key in a ring row:

| Offset | Field | Written as | Left out when |
|---|---|---|---|
| `+0x10` | `s`, signed 64-bit | shortest signed integer | zero |
| `+0x00` tag, `+0x04` number, `+0x08` usd | `l` | tag 1: `{"I": {l, u}}`, any other tag: `{"C": number}` | tag 0 and number 20 |
| `+0x38`, 32-bit | `M` | shortest unsigned integer | 20 |
| `+0x18`, `+0x20`, `+0x28` | `f`: `a`, `o`, `c`, signed 64-bit | struct, each left out when zero | all three zero |
| `+0x30` | `e`, unsigned 64-bit | shortest unsigned integer | zero |

- Fields come in the order `s`, `l`, `M`, `f`, `e`.
- The variant of `l` is a one-entry map with the name `C` or `I` in both
  forms; without field names the inner `I` struct is the list `[l, u]`. `u`
  is written at zero too. A usd word beside tag 0 is not written.
- `l` is left out by `xor eax,20` on the number, or-ed with the tag
  (`0x448a49b..0x448a4a5`). `M` is left out by `cmp r15d,20` (`0x448a605`)
  and not counted by `cmp r15,20` (`0x448a4b8`).

## Results

| Measure | Result |
|---|---|
| States, each written without and with names | 216 (335 positions) |
| Bytes of `0x3bea4b0` equal the Python model | 216 of 216, both forms |
| Three users with positions through the list writer `0x416a630` | equal the model, both forms |
| Derived `Serialize` with rmp-serde 1.3.0 (`model/`) gives the same bytes | 216 of 216, both forms |
| One-byte instruction mutations detected | 19 of 19 |

The states: every field at its integer boundaries, 32 ways of writing or
leaving out `s`, `l`, `M`, `f`, `e`, the count with and without positions,
rings of 2, 3, 15, 16 and 17 rows at several heads and capacities, one-leaf
trees of 0, 1, 2, 3 and 11 rows, and rows with `u` and `r` around `p`.

Mutations: in `0x42065d0` the two leave-out tests and the test that tells a
tree from a ring; in `0x4133590` the test of the walk's first word; the
three constants 20; the tag compare of the leverage writer; and eleven name
bytes.

The model was corrected once. Its first version wrote `M` always, and the
first vectors held no table 20, so it agreed. A generated mutation of
`cmp r15,20` then changed nothing, which led to reading the compare; the
model now leaves `M` out at 20 and the vectors hold tables 20 and 21.

## Limits

- Rows are written into the interpreter's memory. Which #115 functions
  store each field, and which keep a ring or build a tree, was not traced.
- The tree form is run without rows and for one leaf (height 0, up to 11
  rows). The leaf layout (values at `+0x40*i`, keys at `+0x2c8`, length at
  `+0x322`) and the ring layout (72-byte rows, a head inside the capacity)
  are the ones the fixture of
  [perp-rest-risk](../RE-010-node115-exchange-perp-rest-risk/) lays for the
  reader `0x4483bb0`. Trees with inner nodes are not run.
- The vectors hold tags 0 and 1 only. That any other tag is written as `C`
  is read from `cmp dword [rsi],1` at `0x4209d7f`, not run. Table 0 and
  leverage number 0 are in the vectors to see what the writer does; no #115
  function is claimed to store them.
- `model/` types only what the vectors hold: fields `D`, `l` and `S` of the
  row are at their defaults in every vector. It compares bytes, not compiled
  bodies.
- The output buffer never grows and the error exits are not run. Writer
  bytes `+0x1a` and `+0x1c` are zero in every run.
- Lists of 65536 positions or more are not run.
- No progress gate is requested.

Next question: daily volumes (`D`) through `0x414df50`.
