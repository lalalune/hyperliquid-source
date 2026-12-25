# RE-004 #3913 #3924: Scheduled cancel request of the shared action core (0x2c2cb40)

- Component: fees; dependencies: none. Issues: #3913, #3924.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a1586bd55c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,034 bytes, 983 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c2cb40` | 1,034 | main | `Scheduled cancel request with the volume check through the fold 0x2a8ae60` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

`0x2c2cb40` (1,034 bytes) sets, replaces or clears the time at which all orders of a user are cancelled. Its two callers are the direct and the central
schedule-cancel handlers (0x283c900, 0x2c06530). The same request with the volume fold inlined is already matched twice, for two other state layouts, in
RE-004-node115-schedule-request (0x5569580, 0x5569c10); the source here starts from that harness.

Observed in the node code

- Arguments: RDI = result, RSI = state, RDX = address, RCX:R8 = optional time in milliseconds.
- The address is copied and the volume fold 0x2a8ae60 is called with (state, copy). Below 100,000,000 the result is tag 0x11d with the sum divided by 100.0.
  This test comes first, also when no time is given.
- Without a time: the ring-or-tree map at state+0x3fa8 is searched (ring 0x24cb7e0, tree inline, 20-byte keys); a stored deadline is cleared, a missing entry
  is not created, and the result is 0x1a2 (success).
- With a time: conversion to a calendar time (days from 0xaf93b, 0x1628f50); outside the calendar 0x1567a50 builds the error and the tag is 0x89.
- The deadline must be later than the clock at state+0x60 plus five seconds, otherwise tag 0x11b. The seconds are passed as a constant (EDX = 5, ECX = 0), where
  the two inlined relatives convert the constant 5.0. A sum beyond the calendar is replaced by the last representable time (0x4679d0).
- The entry is created if needed (0x2db4460, 0x2422570). A counter above 9 gives tag 0x11c; otherwise the deadline is stored at entry+8 and the result is 0x1a2.

What the source had to say for equal bytes

- The addition of the period sits in a crate of its own (`clock`): the comparison then reads the sum and the maximum through a pointer, as in the node.
- The volume is read through a small private getter that is not marked for inlining. With both address copies in one function rustc merges them, and the
  address is copied once more at the entry.
- The early returns stand in the function itself and both arms end in one shared `Ok(())`.

Inferred: all names and the meaning of the counter. Tags other than those listed are unknown; `First` and `Last` only fix the range of the tag. The rows of the
volume maps and the state type are layouts with filler fields. The callees are relocations here; the local copies are not claimed to match them.

Build devices: a second crate, `#[inline(never)]` on the fold, on the spot lookup and on the overflow reporter, and `remove` as a second user of the perp map.
The body is equal at 3, 6, 8, 12 and 16 codegen units and differs at 1, 2 and 4.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 10 referenced symbols: 5 equal body; 3 different body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<node115_base::l1_map::Entry<fees_schedule::schedule::Address, fees_schedule::schedule::Sc` | `0x2422570` | foundation Entry::or_default for counted time (RE-001-i3906-foundation-relocations-wave2) | different body: 563 bytes built, 332 in the node |
| `<node115_base::l1_map::L1Map<fees_schedule::schedule::Address, fees_schedule::schedule::Sc` | `0x2db4460` | foundation L1Map entry (RE-001-node115-foundation-map-lookup) | different body: 1103 bytes built, 1119 in the node |
| `fees_schedule::schedule::volumes` | `0x2a8ae60` | Seeded user volumes fold compact (RE-001-i3913-fees-relocations-wave2) | different body: 541 bytes built, 565 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-fees-schedule-cancel-core/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-fees-schedule-cancel-core/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
