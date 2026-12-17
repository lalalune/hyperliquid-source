# RE-001 node 115 foundation: named-launch wrapper at 0x5a7b160 (wave 2)

Issue 3906, component `foundation`. Target: Linux x86-64 node 115 (`artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

This packet matches one previously unregistered `.eh_frame` `.text` FDE. It is the second named launch
from `base/src/lu.rs` with the shape of [wave 1](../RE-001-node115-foundation-spawn-wrapper/README.md).
It boxes a 552-byte future and hands it to the worker handoff at `0x15d6730` under the name
`"consensus out_recver"`. A `cargo +1.95.0` release build of [crate/src/main.rs](crate/src/main.rs)
reproduces the linked body. It uses the wave 1 profile and lockfile and reuses
[scheduled.rs](../../../src/node115-base/src/scheduled.rs). All non-relocation bytes are equal. Each of the
18 PC-relative fields maps to a target destination pinned in [replay.py](replay.py), and our matching
symbol has the same role.

| Start | End | Size | Function | Relocation fields |
| --- | --- | ---: | --- | ---: |
| `0x5a7b160` | `0x5a7b2b2` | 338 B | named launch, `"consensus out_recver"` | 18 |

Total: 338 B; 266 / 266 non-relocation bytes equal.

## Observations (from [offline.log](offline.log))

- The body is reached only through the slot `0x64e74b8`, from `0x2af312c` and `0x2cbe77c`.
- The fields have the same roles as in wave 1. Two differences: the 20-byte name is at `0x93b6f3`, and
  the task vtable is `0x64b8eb0`, whose drop entry is `0x5a5cd10`. The Location is again
  `base/src/lu.rs:215:36`.
- The arguments arrive as a 376-byte capture by pointer, a `bool`, an 80-byte capture by pointer and a
  32-byte capture by pointer. The future drop glue `0x5a5cd10` reads the state byte at `0x220`. In the
  unresumed state and in state 3 it drops the same three captures, at offsets 0 (`0x5a572a0`), `0xa8`
  (`0x5a4e800`) and `0x50` (`0x5a3aaf0`). State 3 drops nothing else. The `bool` is at `0x221`.
- Negative controls (scratch driver, same profile) are in the log. Of the 24 capture mention orders
  with a 48-byte await state, the best was head, tail, flag, middle: 338 B, 67/75 instructions equal,
  with the future 8 bytes short. A 56-byte await state reached 66/75, with the 80-byte capture moved to
  offset 0x20. Larger states reached 58/75. Any 8-byte local held across the await reached 75/75: a
  counter, a reference to the tail capture, or a value created before the await.

## Inferences

- A 32-byte capture without a niche goes first. The 48-byte await state and one 8-byte saved local
  occupy `0x20..0x50` and `0xa0..0xa8`. The two niche-bearing captures and the `bool` follow, as in wave 1.
- State 3 drops only the captures, so the awaited future and the saved local have trivial drop glue.

## Unknowns

- The capture types, the awaited future, the 8-byte local and the poll function are not claimed.
  `Head`, `Middle`, `Tail`, `Wait` and the counter are layout stand-ins.
- `0x5a7e360` (473 B, name `"node_ip_updater"` at `0x93b78b`) clones two `Arc` values and a buffer
  before boxing, and stays unregistered.

## Verification

```bash
python3 research/work-items/RE-001-node115-foundation-spawn-wrapper-w2/replay.py
python3 -m unittest tests/test_node115_foundation_spawn_wrapper_w2.py
```

`replay.py --write` regenerates `bodies.bin` and `windows.json`. Without `--write` it checks them.
The crate builds offline from the vendored crates under `src/*/vendor`. The script statically reads
the pinned node and never executes it. New code is MIT.
