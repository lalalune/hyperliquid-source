# RE-004 · Fees data objects: Debug vtables of OrderBuilderInfo and SubBuilder (partial)

- Issue #3913 (fees). Target: Linux x86-64 `artifacts/node/115/hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The node is only read.
- Status: partial data closure. 3 of the 4 vtables equal a build. No window is registered or changed, and no gate is requested.
- Parent packet: [RE-004-node115-fees-data-objects](../README.md), which listed these four vtables as "not compared".

## Observations (checked by `check.py` against the node)

`0x2d48450` (`<&OrderBuilderInfo as Debug>::fmt`) and `0x2d48b00` (`<&SubBuilder as Debug>::fmt`) are registered fees windows.
Their name strings and field vtables:

| Struct (string) | Field (string) | Offset read | Field vtable | Method |
| --- | --- | --- | --- | --- |
| `OrderBuilderInfo` (0x454e40) | `builder` | +0x20 | 0x64503a0 (size 20, align 1) | 0x4301aa0 |
| | `fee_rate` | +0x18 | 0x6452ba8 (size 8, align 8) | 0x2e21fb0 `<Decibps as Debug>` |
| | `sub_builders` (last field, `&&`) | +0x00 | 0x6452bc8 (size 8, align 8) | 0x22f4a30 |
| `SubBuilder` (0x616d67) | `builder` | +0x08 | 0x64503a0 | 0x4301aa0 |
| | `share` (last field, `&&`) | +0x00 | 0x64526c0 (size 8, align 8) | 0x2c7c7e0 `<&Decibps as Debug>` |

- 0x4301aa0 copies the 20-byte value to the stack and calls `core::fmt::write` with the template at 0x438f6b
  (`User(`, one argument, `)`). It loads the Display fn of the argument from the GOT (slot 0x64e0ae0 -> 0x150d0c0). Main
  registers it as `node115-dcopy-4301aa0` (consensus, "concrete type not established"), a copy of `Validator::fmt` 0x581f7a0.
  Inference: it is `<User as Debug>::fmt`, `write!(f, "User({a})")` with `let a = self.0`.
- 0x22f4a30 (205 B) reads the pointer and length of the Vec, steps over 32-byte elements with element vtable 0x64334e0, and
  calls `DebugList::entry` through GOT slot 0x64dfa40, which it keeps in `rbp` (0x22f4a8e). Inference: `<&Vec<SubBuilder> as Debug>::fmt`.
- Inferred types: `SubBuilder { builder: User, share: Decibps }` (32 B) and
  `OrderBuilderInfo { builder: User, fee_rate: Decibps, sub_builders: Vec<SubBuilder> }`. `Decibps` is `derive(Debug)` on
  `Decibps(u64)`, the source that [RE-007-node115-stream-e2-debug-byte-matches](../../RE-007-node115-stream-e2-debug-byte-matches/README.md)
  matched for 0x2e21fb0 and 0x2c7c7e0.

## Result

`build_compare.py` builds [harness/main.rs](harness/main.rs) with `Addr` (the Display stand-in) in its own rlib
[harness/addr.rs](harness/addr.rs), and as a control the one-crate [harness/single.rs](harness/single.rs) (rustc 1.95.0,
opt-level 3, overflow checks, ThinLTO, explicit `-C codegen-units=16`). It then runs the unchanged RE-002 `compare.py` over all objects of each build.
[results.json](results.json):

| Object | Two crates | One crate (control) |
| --- | --- | --- |
| 0x64503a0 (User) | equal | callee differs |
| 0x6452ba8 (Decibps) | equal | equal |
| 0x64526c0 (&Decibps) | equal | equal |
| 0x6452bc8 (&Vec<SubBuilder>) | equal | equal |

| Function | Two crates | One crate |
| --- | --- | --- |
| 0x4301aa0 User Debug (68 B) | equal | not paired (Display fn taken with `lea`, not a GOT load) |
| 0x2d48b00 SubBuilder Debug | equal | callee differs |
| 0x2d48450 OrderBuilderInfo Debug | equal | callee differs |
| 0x2e21fb0 / 0x2c7c7e0 Decibps Debug | equal | equal |
| 0x22f4a30 &Vec<SubBuilder> Debug | equal | equal |

- 0x64503a0 needs the Display impl in another crate. Inside one crate rustc takes the fn address with `lea` (one opcode byte
  differs), and the 68-byte body no longer pairs.
- 0x6452bc8 needs the explicit `-C codegen-units=16`. Without it (first version of this packet) our
  `<&Vec<SubBuilder> as Debug>::fmt` is 514 B: it inlines `DebugList::entry` and calls the element fmt directly four times.
  With it the body is 205 B and calls `entry` through the GOT like the node's 0x22f4a30. The parent packet's 0x64690b0
  (`<&Vec<f64> as Debug>`) closes the same way.
- Not claimed: `Addr` Display is a stand-in for the node 0x150d0c0 (a rust-core window). This packet does not change the
  owner or label of `node115-dcopy-4301aa0`.

## Reproduce

    python3 -B research/work-items/RE-004-node115-fees-data-objects/builders/build_compare.py   (rustc 1.95.0; rewrites results.json)
    python3 -B research/work-items/RE-004-node115-fees-data-objects/builders/check.py           (offline, no build)
    python3 tools/run_tests.py --only tests/test_fees_builder_vtables_115.py

[offline.log](offline.log) holds these runs.
