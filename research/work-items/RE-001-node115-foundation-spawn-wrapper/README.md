# RE-001 node 115 foundation: named-launch wrapper at 0x5a79380

Issue 3906, component `foundation`. Target: Linux x86-64 node 115 (`artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

This packet matches one previously unregistered `.eh_frame` `.text` FDE. It is a named launch from
`base/src/lu.rs` that boxes a 224-byte future and hands it to the worker handoff at `0x15d6730` under
the name `"override fraction updater"`. A `cargo +1.95.0` release build of [crate/src/main.rs](crate/src/main.rs)
reproduces the linked body. The build uses thin LTO, 16 codegen units, overflow checks, PIE and
tikv-jemallocator, and it reuses [scheduled.rs](../../../src/node115-base/src/scheduled.rs).
All non-relocation bytes are equal. Each of the 17 PC-relative fields maps to a target destination
pinned in [replay.py](replay.py), and our matching symbol has the same role.

| Start | End | Size | Function | Relocation fields |
| --- | --- | ---: | --- | ---: |
| `0x5a79380` | `0x5a7949a` | 282 B | named launch, `"override fraction updater"` | 17 |

Total: 282 B; 214 / 214 non-relocation bytes equal.

## Observations (from [offline.log](offline.log))

- The body is reached only through the slot `0x64e74c0`, from `0x2af317e` and `0x2cbe7ce`.
- Field roles are pinned in `replay.py`. They cover the jemalloc `malloc` and `memcpy` slots, the
  launch Once at `0x64f03d8`, the 25-byte name at `0x93b67b` and the task vtable `0x64b8e18`. The
  vtable drop entry is `0x5a3c960` and its poll entry is `0x5a794a0`. The handoff is `0x15d6730`, with
  `handle_alloc_error` after it. The Once closure vtable is `0x6401200`, with the Location
  `base/src/lu.rs:215:36` and the `Once::call` slot. The remaining fields are the boxed-task drop
  `0x15dacd0`, `panic_in_cleanup` and `_Unwind_Resume` at `0x63f0a50`.
- The future drop glue `0x5a3c960` reads the state byte at offset `0xd9`. In both the unresumed
  state (0) and the suspended state (3), it drops an `Arc` at `0xd0` and a 40-byte capture at `0xa8`.
  That capture drop at `0x5a50500` releases a tokio channel sender and an `Arc`. In state 3 it also
  drops a nested timer future below `0xa8`. The wrapper writes the capture byte at `0xd8` and state 0
  at `0xd9`.
- Negative controls are in the log. Each was a scratch build of the same driver with the same
  profile. Plain `[u64; 5]` and `u64` captures put the upvars first: 264 B, 43/60 instructions equal.
  A `bool` capture swaps the capture byte and the state byte: 45/60. Mention order a, b, c gives 45/60.
  Mention order b, c, a written directly gives 46/60: stack slot coloring makes the frame 0xe8, not 0xf8.
  Boxing into a `Task` before `start` gives the same 46/60. The order b, c, a passed through an
  `#[inline]` generic `spawn_named`, or bound to a `let` first, reaches 60/60.

## Inferences

- In the coroutine layout, the captures sit after the 168-byte await state because they carry pointer
  niches. The capture with offset `0xd8` is a `u8`-like value, not a `bool`. A `bool` would be placed
  after the state byte.
- The future is created in a separate binding or a generic helper before it is boxed. Only then does
  rustc keep the 0x10-byte Once closure slots apart from the future.

## Unknowns

- The real capture types, the awaited future, and the poll function at `0x5a794a0` are not claimed.
  `Capture`, `Wait` and `step` are layout stand-ins, chosen only for their size, niche and drop.
- The sibling wrappers `0x5a7b160` (338 B) and `0x5a7e360` (473 B) use the same handoff. They stay
  unregistered.

## Verification

```bash
python3 research/work-items/RE-001-node115-foundation-spawn-wrapper/replay.py
python3 -m unittest tests/test_node115_foundation_spawn_wrapper.py
```

`replay.py --write` regenerates `bodies.bin` and `windows.json`. Without `--write` it checks them.
The crate builds offline from the vendored crates under `src/*/vendor`. The script statically reads
the pinned node and never executes it. New code is MIT.
