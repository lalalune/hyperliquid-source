# RE-006: triggers and price limits of all TWAPs, the four upper copies

Node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Task: consensus-evm-alt slot, unmatched first-party
functions called from the block handlers. Each rebuilt function has the size of the whole FDE and equals it in all bytes outside its operands.

| Node function | Bytes | Raw-equal | Instance |
| --- | ---: | ---: | --- |
| `0x5a1a490`, all spot TWAPs | 3,078 | 2,988 | `check::<Spot>` |
| `0x5a1b0a0`, all spot TWAPs | 3,078 | 2,988 | `check::<Spot>` |
| `0x5a18b30`, all perpetual TWAPs | 3,244 | 3,131 | `check::<Perp>` |
| `0x5a197e0`, all perpetual TWAPs, second state layout | 3,244 | 3,130 | `check::<PerpLong>` |

## Observations

- Each function has one direct call: `0x5a1a490` from `0x54af10b`, `0x5a1b0a0` from `0x54bb97b`, `0x5a197e0` from `0x54d29d0`, `0x5a18b30` from `0x54d867f`.
- `0x5a18b30` and `0x5a197e0` differ in two field offsets and their callees: the clearinghouse vector is at +0x7c0 of the state in the first and at
  +0x1330 in the second. The lazy price inserts they call were already registered with the same two offsets (`0x4da3d30`, `0x4da45a0`).
- The spot copies are equal outside their operands. They differ in the finish function only (`0x5a18840`, `0x5a18550`).
- What the functions do is described in RE-001-i3906-foundation-dec24-wave26, which matched the copies `0x2d331a0` and `0x2d33e50`.
  `harness/` starts from that packet. New here: the state is an associated type of `Side`, and `LongState` is its second layout.

## Source form

`LongState`, `PerpLong` and `finish_perp_long` have to be in the module of `Perp` (`tracker.rs`). In `check.rs` they give 3,308 bytes instead of
3,244, as the copy of the user and the order is then not removed. This is a property of the codegen units, not a claim about the node's modules.

## Unknowns

- Of `LongState` only the time and the clearinghouses are modelled; the rest is padding.
- The harness has stand-ins for the tree step of the map iterator, the lookup and lazy price insert, the finish, start and removal functions, and the
  error type with its drop and vtable. Their operands are marked `NOT PROVEN` in `records.json`: only the place of the call supports them.
- Names of functions, fields and types are inferred. No component gate changes, no claim about a linked image.

## Checks

`python3 -B verify.py --rebuild --self-test` builds twice with Cargo 1.95.0, offline, with an empty `CARGO_HOME` and no registry entry in
`Cargo.lock`, compares both builds with `bodies.bin` and `records.json`, and flips one bit of every compared byte. `offline.log` is its output.
Nothing is linked into an executable or run.
