# Exchange: checks of a lending operation and its run through the account wrapper (0x2c74e40)

- Component: exchange; dependencies: none. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `74e4301532`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,495 bytes, 1,405 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c74e40` | 1,495 | main-u13 | `Exchange lending operation of an account: portfolio-margin gate, two period counters, reserve and spot-account checks, then the inlined account wrappe` |

Builds: `main-u13` is `harness/Cargo.toml`, 13 units.

Three action handlers (0x29491d0, 0x2c0ba40, 0x2c74a70; registered as `*_system_bole` and `name_request`) call this function with the state, a user and a 32-byte operation: 16 bytes of amount at +0, a token at +0x10, a kind from 0 to 3 at +0x18. It checks the operation and runs it through the same account wrapper as 0x2c3a010, 0x2c3b470 and 0x2c39080 (packets RE-010-node115-abstraction-*), which is inlined here.

What the node code does, in this order (offsets are those of the state):

1. The row of the user (0x2a8a770): class 4 at +0x3c while bit 0 of +0x7b8 is clear -> error 0x189.
2. A period counter of the user in the map at +0x6f8 (entry 0x3cd49f0, `or_default` 0x3f18080, counter at +0x20 of the row, limit at +0x758), then one for all users at +0x768 (limit at +0x748), both through 0x420bdc0 with a copy of the time at +0x60. If either refuses -> error 0xf1 with byte 9.
3. The token is not a key of the map at +0x6c8 -> error 0xf1 with byte 0.
4. The user has a row in the map at +0xa18: kinds 0 and 2 -> error 0x15; kinds 1 and 3 -> error 0x15 unless the token is 0 and the byte +0xb7 of the row's value is set.
5. The wrapper: the class is read again. The operation (0x2c3e8b0) runs alone if class 4 has +0x7b8 set, or another class has bit 0 of +0x7b9 set or is below 3. Otherwise the rate check 0x239e390 comes first and returns its error, then 0x2a88af0, the operation, and 0x2a88380 for class 4 or 0x2a882a0 for the others. The place is the spot place (tag 0), because the action names a token and not a DEX.

The result is the error of the operation (112 bytes) or the tag 0x1a2.

Observed in the machine code and needed for the match: 0x2a88af0 and 0x2a882a0 get the caller's pointer to the user, 0x2a88380 gets a copy that is made at the start of the wrapper; so the wrapper takes the user by reference and makes one copy. The second test of +0x7b8 is a comparison with 1, the first one tests bit 0.

Build devices, not claims about the node:

- 13 codegen units (9 give the same bytes; 6, 10 and 16 do not), `weight` functions and the module `tables`, which keep units apart.
- `std::hint::cold_path()` in the branch `token != 0`. The node's block order needs a branch weight there or an equivalent change of the block frequencies. Editing the weights in the build's own IR showed this: several other pairs of weights give the same code, and where the weight comes from in the original is not known.
- `Exchange::discard`, a second user of the drop glue of the error, so that 0x2c94f00 stays a call.
- The bodies of all callees are stand-ins with the right signature; the closure 0x2c3e8b0 only uses its four captures (user, token, kind, amount).

Inferred: all names, the meaning of the class numbers, that +0x6c8 holds lending reserves, and that the two counters are rate limits.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 10 different body; 4 equal body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<base_l1::err::L1Err>` | `0x2c94f00` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 842 in the node |
| `<abstraction::state::Exchange>::system_bole::{closure#0}` | `0x2c3e8b0` | mode-priced order, third instance (layout of, other callees), called from and (R (RE-010-i3919-exchange-relocations-wave3) | different body: 387 bytes built, 1272 in the node |
| `<base_l1::l1_map::L1Map<base_l1::User, abstraction::locus::Rates>>::entry` | `0x3cd49f0` | foundation L1Map entry (RE-001-node115-foundation-map-lookup) | different body: 124 bytes built, 1004 in the node |
| `<base_l1::period::PeriodCounter>::record` | `0x420bdc0` | foundation base bucket_guard::period_counter::PeriodCounter::record (RE-001-node (RE-001-node115-period-counter-identity) | different body: 81 bytes built, 491 in the node |
| `<abstraction::locus::Locus>::row` | `0x2a8a770` | Open-order row lookup, compact state layout (RE-004-node115-open-order-row) | different body: 53 bytes built, 367 in the node |
| `<abstraction::locus::Locus>::moved` | `0x2a882a0` | l1/qtys Result<u64, L1Error> to Option<u64> wrapper of, moved error dropped out  (RE-007-i3920-qtys-result-option-wrapper) | different body: 256 bytes built, 209 in the node |
| `<abstraction::locus::Locus>::prepare` | `0x2a88af0` | Exchange::begin_user_abstraction Direct, 406 B) (RE-007-i3920-dex-registry-abstraction-wave2) | different body: 259 bytes built, 406 in the node |
| `<abstraction::locus::Locus>::refresh` | `0x2a88380` | pdi user refresh: inner update, then if the id is in the L1Map<u64> at state +0x (RE-007-i3920-pdi-refresh) | different body: 418 bytes built, 705 in the node |
| `<base_l1::l1_map::Entry<base_l1::User, abstraction::locus::Rates>>::or_default` | `0x3f18080` | foundation base/src/l1_map Entry::or_default monomorphization (RE-012-node115-wa (RE-001-node115-l1map-dispatch-references) | different body: 358 bytes built, 425 in the node |
| `abstraction::limits::check_rate` | `0x239e390` | exchange per-user two-period action check: IndexMap entry or_insert_with, two Pe (RE-010-i3919-exchange-user-rate-check) | different body: 186 bytes built, 273 in the node |

Panic locations in first-party files: the node names `l1/src/exchange/impl_abstraction.rs:276:28`, `l1/src/exchange/impl_abstraction.rs:279:28`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-lending-operation/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-lending-operation/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
