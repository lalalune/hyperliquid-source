# RE-007 #3916 · The MessagePack bytes #115 writes for the daily volumes of a `user_to_state` row

- Component ID: risk (Clearinghouse state). Follow-up to
  [perp-user-state-rmp](../RE-007-i3916-perp-user-state-rmp-115/) (merged
  PR #18926), which ran rows without daily volumes and left field `D`
  unrun. Open PR #18950 does the same for field `p`; this packet does not
  depend on it.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `60fee1c663` (main of 2026-12-24).
- Claim status: observation for the #115 bytes and the interpreted vectors.
  The Python model and the Rust types in `model/` are validated against
  those vectors only. No function body is claimed equal and nothing in
  `src/` changes.
- Scope included: field `D` of the row value written by `0x3bea4b0`: the
  list writer `0x414df50..0x414e28f`, the pair writer
  `0x41c29e0..0x41c2c2f`, the date writer `0x41b0be0..0x41b0cfe`, the
  volumes writer `0x3674bc0..0x3674d9d` and the tree step
  `0x37c4c80..0x37c4ea4`.
  Excluded: trees of more than one node, the JSON twins, every reader. The
  binary was parsed and interpreted, never executed.

Earlier work on the same functions:
[residual-user-volumes](../RE-001-node115-residual-user-volumes/) compares
the body of `0x3674bc0` (keys `a`, `c`) and follows field `D` of another
writer, `0x3bff1d0`, through `0x414df50` and `0x41c29e0`; its
`comparison.json` holds neither of the two. They are shared callees,
reached here from `0x3bea4b0`.
[user-value-d-writer](../RE-008-user-value-d-writer-115/) reads the JSON
twin statically as a list of `[date, {a, c}]` pairs. The bytes here agree
with both. New here: the MessagePack side is run, on both forms of the map,
and the bytes of whole rows are checked.

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-perp-user-state-daily-volumes-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-perp-user-state-daily-volumes-115/offline.log -
```

`--target-only` skips the Rust comparison. Needs Python 3 and Rust 1.95.0; no
network.

## What #115 writes

Row words `+0x28..+0x40` hold the daily volumes. Field `D` is a list of
pairs `92`, date, volumes, and is left out when there are no days, in
either form.

| Word `+0x28` | Form | Order written |
|---|---|---|
| `0x8000000000000000` | tree: root at `+0x30`, height at `+0x38`, length at `+0x40` | slot order of the leaf |
| anything else | ring of 24-byte rows: capacity at `+0x28`, rows at `+0x30`, head at `+0x38`, length at `+0x40` | from the head, wrapping at the capacity |

A ring row:

| Offset | Field | Written as | Left out when |
|---|---|---|---|
| `+0x00`, 32-bit | date word of chrono | text `YYYY-MM-DD` (`0x41b0be0`) | never |
| `+0x08` | `a`, unsigned 64-bit | shortest unsigned integer | zero |
| `+0x10` | `c`, unsigned 64-bit | shortest unsigned integer | zero |

- The four bytes after the date word are not read: the vectors fill them
  with `a5`.
- The volumes are a struct of the words written; a day with both at zero is
  still listed, with `90` / `80`.
- Years outside 0..=9999 carry a sign (`+10000`, `-0001`), as in field `l`.

## Results

| Measure | Result |
|---|---|
| States, each written without and with names | 72 (195 days) |
| Bytes of `0x3bea4b0` equal the Python model | 72 of 72, both forms |
| Three users with daily volumes through the list writer `0x416a630` | equal the model, both forms |
| Derived `Serialize` with rmp-serde 1.3.0 (`model/`) gives the same bytes | 72 of 72, both forms |
| One-byte instruction mutations detected | 11 of 11 |

The states: 21 dates, both volumes at 12 unsigned boundaries, days with one,
both or no volume, no days in a ring and in a tree, rings of 2, 3, 15, 16
and 17 days at several heads and capacities, one-leaf trees of 1, 2, 3 and
11 days, and rows with `u` and `r` around `D`.

Mutations: in `0x3bea4b0` the test that leaves `D` out, its name byte, the
test that tells a tree from a ring, the test that a ring wraps and the
24-byte step to its head; in `0x414df50` the test of the
walk's first word; in `0x41c29e0` the pair header; in `0x3674bc0` both
leave-out tests and both name bytes. Outcomes are in `offline.log`.

## Limits

- Rows are written into the interpreter's memory. Which #115 functions
  store a day, and which keep a ring or build a tree, was not traced.
- The tree form is run without rows and for one leaf (height 0, up to 11
  days). The leaf layout (volumes at `+0x10*i`, date words at `+0xb8`,
  length at `+0xe6`) is inferred from the offsets `0x37c4c80` reads and
  from the layout of the position leaf; the model agreed on the first run.
  The fixture lays the leaf in the order of the signed date word. The writer
  only walks the slots, so the order a real tree keeps is not shown here.
- `model/` types only what the vectors hold: fields `p`, `l` and `S` of the
  row are at their defaults in every vector. It compares bytes, not compiled
  bodies.
- The output buffer never grows and the error exits are not run. Writer
  bytes `+0x1a` and `+0x1c` are zero in every run.
- Lists of 65536 days or more are not run.
- No progress gate is requested.

With PR #18926 and PR #18950 each field of a `user_to_state` row has been
run, separately: no state here holds `D` beside `p`, `l` or `S`.
`tests/test_perp_user_state_daily_volumes_115.py` reruns the target side.
Next question: the other fields of `user_states`, starting with
`users_with_positions` through `0x4152580`.
