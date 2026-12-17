# Node 115: MessagePack field writer for an Abstraction value

One function of node 115 (225 bytes) is rebuilt from source in `harness/`
with rustc 1.95.0 (ThinLTO, overflow checks, 32 codegen units). The harness
uses the recovered action-wire types in
`src/node115-alt-trading-action-serialize` and writes them with
`rmp_serde::to_vec_named` only. The body has the extent of the function in
the node and no differing byte outside relocation fields; 195 bytes are
equal as they stand. The jump table it reads (0x5ed11c) is checked entry by
entry against the compiled case labels.

| Function | Size | Address |
| --- | ---: | --- |
| `Compound::serialize_field` for `Abstraction` | 225 | 0x2458130 |

## What the body shows

- Observed: the key arrives as an argument (pointer, length) and is written
  with rmp `write_str` (0x25e8750) when the named flag at +0xb of the
  serializer is set; the value arrives as a byte and selects one of five
  one-letter names through a jump table: 0 e, 1 i, 2 z, 3 u, 4 p, which is
  the `Abstraction` enum of the action-wire model.
- Observed callers: 0x240dc20 and 0x240ea80 (action serializers, key
  `abstraction`) and 0x2414b20 (a state struct with one-letter keys,
  key `a`). Attributed to action-wire, which defines the type.
- Inferred: three call sites with two keys keep the key out of the
  function, and with only the borrowed MessagePack writer in use the enum
  writer is inlined into it. A harness that also writes JSON keeps
  `Abstraction::serialize` out of line and does not reproduce it.

## What is not established

- The struct behind 0x2414b20 is a stand-in (`StateA`); the three callers
  are not compared here (they are on the action-wire list).
- Object-file comparison with masked relocation fields, no linked image,
  nothing executed. No progress gate changes.

## Reproduce

    python3 verify.py --self-test             # committed body and 8 controls
    python3 verify.py --rebuild --self-test   # also rebuilds the harness

`offline.log` is the raw output of the second command.
