# RE-012 #3927, dec24 wave 29: release of a future that holds a worker thread handle (3 FDEs, 2,423 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run.
- Result: each function equals one compiled function outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal` for all three.

| Function | Size | Build |
| --- | ---: | --- |
| `0x2a962a0` | 783 | default |
| `0x2c845c0`, `0x5a3d030` | 820 | feature `plain` |

This is the future that the p01 packet (`RE-012-node115-node-runtime-p01-probes`, `0x2ac6e40`) left unknown.

## Observed

- The state byte is at `+0x6f0`. State 0 owns a stream at `+0`, a string at `+0x98` and an enum at `+0xb0`. The enum holds
  two lists of 72-byte rows, a value released by `0x2ac9060`, or a box of 0x1830 bytes.
- State 3 owns the awaited future at `+0x328`, then a thread handle at `+0x310` (`pthread_detach`, then two `Arc`s), a
  string with a tree map at `+0x2e0`, the enum at `+0x200` and the stream at `+0x148`. They are released in that order.
- The awaited future holds a string at `+0x348` and, at `+0x360`, the database future `0x2ac6d10` (or its copies).
- Four bytes from `+0x6f2` are cleared on the way.
- `0x2a962a0` is called from `0x2ac6e40` and from `0x2ad7140`, which holds `node/src/gossip_config.rs` locations.

## What the bytes required

- The string argument may be consumed and is then assigned again. That gives its flag the first place (`+0x6f2`) and keeps
  its 24 bytes at `+0x1e0` across the await.
- All arguments arrive in one struct. Its release is inlined for state 0 and has its own abort call. With separate
  arguments there is one abort call less (777 bytes).
- 783 or 820 bytes depends on the unit, not on the source. In 820 bytes the release of the thread `Arc` may unwind, so there
  is one more landing pad. In 783 bytes std's `nounwind` is known there, because the unit also imports std's thread code.
  The harness causes that by reading the current thread. RE-015 (`node115-supervision-monitor-drop`) found the same effect.

## Inferred, not established

- All names, the spelling, and that this is a checkpoint transfer. The types are layout stand-ins.
- The owner is node-runtime because of the callers named above. No location inside the functions shows it.
- What makes the node's unit for `0x2a962a0` import the thread code.
- The bodies of the callees are stand-ins and are not compared.

## Checks

`verify.py` checks the target digest, the complete FDEs, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, and the address of
`_rjem_sdallocx` and `_Unwind_Resume`. `--rebuild` makes two offline builds of each form, each with an empty `CARGO_HOME`,
and requires the committed bodies. `--self-test` rejects one flipped bit at every byte outside the relocation fields plus
six structural corruptions per function.
