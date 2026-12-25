# RE-010 #3919 · The `open_order_tracker` field of #115's Clearinghouse writer

- Component ID: exchange (`src/node115-leverage-aggregate`), follow-up to
  [margin-index-rows](../RE-010-i3919-margin-index-rows-115/) (PR #18414),
  which ended with this as its next question.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `081ba7afc7` (main of 2026-12-24, which
  holds merged PR #18414).
- Claim status: observation for the #115 bytes and the interpreted vectors;
  the Rust writer is validated against those vectors only.
- Scope included: the instructions `0x448161a..0x44816ba` of the MessagePack
  Clearinghouse writer `0x4481380..0x4481b3a`, with their callees
  `0x41c6610` (name), `0x4199f80` (struct header) and `0x4158510`
  (`user_to_data`). Observed, not reconstructed: the six-field struct
  `user_states` around it, `0x448144e..0x44816d9`.
  Excluded: the other eighteen fields of the writer, its callers, the JSON
  writer `0x4482170`, and every reader. The binary was parsed and
  interpreted, never executed.

## Reproduce

```sh
python3 -B research/work-items/RE-010-i3919-open-order-tracker-field-115/verify.py \
  | diff -u research/work-items/RE-010-i3919-open-order-tracker-field-115/offline.log -
```

`--target-only` skips the Rust replay. Needs Python 3 and Rust 1.95.0; no
network.

## What #115 writes

The writer keeps the Clearinghouse in `r15`, the MessagePack writer in `r14`
and tests writer byte `+0x1b` before every name.

| Step | Instructions | Bytes without names | Bytes with names |
|---|---|---|---|
| Field name | `0x448161a..0x448163f`, `0x41c6610` | none | `b2` `open_order_tracker` |
| Struct of one field | `0x448163f..0x448166e`, `0x4199f80` | `91` | `81` |
| Inner field name | `0x448166e..0x448169b`, `0x41c6610` | none | `ac` `user_to_data` |
| Value | `lea rdx,[r15+0xa8]`, `0x4158510` | the list of users | the list of users |

- The field is written when the index has no users: `91 90`, and with names
  `b2 … 81 ac … 90`.
- The type name `OpenOrderTracker` (16 bytes at `0x456c30`) is passed to
  `0x4199f80` and does not reach the output: changing its length leaves all
  bytes the same.
- The field is the fifth of six in `user_states`.

## The struct around it (observation)

`0x448144e..0x44816d9` was run with every callee real, on a fixture whose
other collections are empty, with the flag at `+0x140` set to 0 and 1 in the
interpreter's memory.

| # | Name | Clearinghouse offset | Callee | Bytes here |
|---|---|---|---|---|
| 0 | `user_to_state` | `+0x60` | `0x416a630` | `90` |
| 1 | `users_with_positions` | `+0x110` | `0x4152580` | `90` |
| 2 | `check_all_users_for_liquidatables` | `+0x140` | `0x4199740` | `c2` / `c3` |
| 3 | `asset_to_oi_szi` | `+0xf0` | `0x3c6e260` | `90` |
| 4 | `open_order_tracker` | `+0xa8` | this packet | as above |
| 5 | `ar` | `+0x128` | `0x44f84f0` | `90` |

Without names the struct opens with `96`; with names the writer puts
`ab` `user_states` `86` first and each name before its value. The names and
their order agree with the JSON writer's table in
[clearinghouse-user-states](../RE-008-clearinghouse-user-states-115/).
The inner name differs from the JSON-side source crate: this writer loads
the 12 bytes `user_to_data` at `0x7d252c`, while
`src/node115-risk-user-states-pretty` names the field `u` for the JSON
writer. The JSON helper `0x44f4610` was not read here.
Nothing in `src/` is built from this table here: non-empty values of the
other five fields were not run.

## Rust

`write_open_order_tracker(users, named, out)` in
`src/node115-leverage-aggregate/user_to_data.rs` writes the four steps above
and calls `write_user_to_data`.

## Results

| Measure | Result |
|---|---|
| States of the earlier packet written as the whole field, both forms | 136 |
| Field equals fixed head plus the bytes of `0x4158510` alone | 136 of 136 |
| Rust bytes equal, both forms | 136 of 136, and the index without users |
| Instruction mutations that must change the bytes | 6 of 6 detected |
| Mutation that must not (type-name length) | bytes the same |
| `user_states` observations | 8 |

Mutations: the two name tests inverted, both name lengths, the field count,
and the displacement `+0xa8`.

## Limits

- Only this field is reconstructed. Nothing in `src/` writes a whole
  Clearinghouse, so `write_open_order_tracker` has tests as its only caller.
- The window starts in the middle of `0x4481380`. Its registers are set to
  what the prologue `0x4481380..0x44813a1` leaves (`rbx` result slot, `r15`
  Clearinghouse, `r14` writer, `r12` the Ok word); the instructions before
  the window are not run. A run that reaches any other instruction of the
  writer stops the replay.
- The output buffer is preallocated; the grow paths (`0x43bd910`) and the
  error exits are not run.
- Limits of the two earlier packets still hold: modelled allocator and
  `memcpy`, stand-in hash seeds, small chains.
- The earlier packet's `offline.log` is regenerated here because its
  verifier lists the tests of the two files this change adds a test to.
- No progress gate is requested.

Next question: non-empty `user_to_state` through `0x416a630`, which needs a
#115 replay of the per-user state rows before the struct can be written
from `src/`.
