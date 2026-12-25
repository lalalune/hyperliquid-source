# Exchange approve_agent, direct state copy (0x2c75620)

- Component: action-dispatch; dependencies: none. Issues: #3924, #3914.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a76b48d421`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (3,419 bytes, 3,291 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c75620` | 3,419 | main | `<ag::Exchange<()>>::approve_agent` |

Builds: `main` is `probe/Cargo.toml`, 6 units.

`0x2c75620` is the third copy of the agent approval of `RE-010-i3919-approve-agent` (which holds the timed and the
recording copy). Names and types are inferred. The rebuilt body models the whole function; its callees are stand-ins.

What it does, with offsets from `0x2c75620`:

- An agent other than the zero address must not be a user of a perpetual dex (0x510-byte rows of the list at state
  `+0x7c0`) or of the spot table (`+0x3f0`): error tag 0x55.
- An expiry must lie between now + 6 s and now + 15,552,000 s (180 days): error tag 0x58. `now` is at state `+0x60`.
- A user with a row in the pending table is refused (error enum of the harness, `V371`).
- Without a name the main agent is set (`0x3be8990`). With a name and the zero address the named agent is erased
  (`0x3be79a0`), otherwise it is set (`0x3be7200`).
- The bonus passed in `r9` to `0x3be7200`: 10 for a member of the chain's set of addresses (`0x46f3fc0`); else 0 below a
  volume of 10,000,000, and 10 + min(volume / 10,000,000,000, 70) from there on. `0x3be7200` allows 2 * bonus + 3 named
  agents (saturating, `+0x3ee..+0x41a`) and puts that limit into its error 0x5a (`+0x6c2`).
- The volume is that of the user plus that of its sub-accounts (`+0x8c6..+0x934`): first the closure `0x29dfea0` for the
  user, then the fold `0x294bcd0` over the optional list of 0x40-byte rows. The sum reports an overflow and saturates.
- At the end the open vaults that the user leads are collected and dropped.

What the comparison needed:

- `Both` and `SubAddresses` stand for the iterator chain of the volume sum. Their `fold` is always inlined and the fold over
  the list is in a module of its own (`sums`), so that both parts stay calls with pointer arguments, as in the node.
- The lookup of the sub-accounts is part of the chain expression. As a separate `let` before the chain, the lookup key
  lives on to the end of the sum and gets another stack slot.
- Build devices (no claim about the node): 6 codegen units; the filler modules; `weigh_raw`; second users of the tables, of
  the vault list, of the volume sum and of `duration_from_seconds`. They put `Vec<u8>`'s drop into the unit of the function
  and `RawVec<u8>`'s into another one, which gives the two separate tests in the unwind tail (`+0xd1f..+0xd40`).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 20 referenced symbols: 8 equal body; 5 not compiled by this harness; 4 different body; 2 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<indexmap::map::IndexMap<ag::Address, alloc::collections::btree::set::BTreeSet<(ag::Addres` | `0x2b6e540` | indexmap (2.5.0) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash17h01cd9dd91fb5 (RE-002-node115-indexmap-hash-calls-link) | different body: 355 bytes built, 363 in the node |
| `<indexmap::map::IndexMap<ag::Address, ag::SpotState>>::hash::<ag::Address>` | `0x4717440` | action-dispatch RandomState / DefaultHasher address hash (RE-002-node115-indexmap-hash-calls-link) | different body: 355 bytes built, 363 in the node |
| `<indexmap::map::IndexMap<ag::Address, ag::UserState>>::hash::<ag::Address>` | `0x4717440` | action-dispatch RandomState / DefaultHasher address hash (RE-002-node115-indexmap-hash-calls-link) | different body: 355 bytes built, 363 in the node |
| `<alloc::vec::Vec<(alloc::string::String, ag::Address)> as alloc::vec::spec_from_iter_neste` | `0x23703e0` | bound to symbol /^_RNvXNtNtCs[0-9A-Za-z]+_5alloc3vec21spec_from_iter_nestedINtB[ (RE-010-node115-approve-agent-direct) | different body: 1723 bytes built, 1168 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-approve-agent-direct/probe/Cargo.toml
python3 -B research/work-items/RE-010-node115-approve-agent-direct/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
