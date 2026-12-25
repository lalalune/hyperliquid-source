# Spot deploy actions are refused for tokens with a class: the three copies of the token class check

- Component: assets; dependencies: none. Issues: #3908 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `dea6b1303e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (2,691 bytes, 2,535 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c57b00` | 897 | main-u2 | `Spot deploy token class check, copy called by the handler 0x2948700: every token that the action names must have class 0 (0x2c57b00)` |
| `0x55cd180` | 897 | main-u2 | `Spot deploy token class check, copy called by the handler 0x5439240: every token that the action names must have class 0 (0x55cd180)` |
| `0x55cd510` | 897 | main-u2 | `Spot deploy token class check, copy called by the handler 0x5439d70: every token that the action names must have class 0 (0x55cd510)` |

Builds: `main-u2` is `harness/Cargo.toml`, 2 units.

**What the function does.** `fn(out, state: &State, action: &SpotDeployAction) -> Result<(), L1Error>`. The spot deploy handlers 0x2948700, 0x5439240 and
0x5439d70 each call their own copy (0x2c57b00, 0x55cd180, 0x55cd510) after the owner check (0x2c58950 in the first handler). It collects the tokens
that the action names and refuses the action when one of them has a nonzero class.

The action is the enum of sixteen variants of RE-004-node115-spot-deployer-check, whose tag lies in the capacity niche of variant 8:

1. 0, 1 and 10 name no token here: success.
2. 4 names two tokens at +8 and +0x10. They are collected through 0x2358cb0 (0x5b71b80 for the other two copies), which stops at the first number past
   the token rows with error 0xfa.
3. 5 names a pair at +0x48: error 0x154 from 0xccccccccccccccc (`usize::MAX / 20`) up, error 0x66 above 9,999 or past the pairs (rows of 0x20 bytes,
   pointer at state +0x98, length at +0xa0), both with the number. Both tokens of the pair are taken (0x22b3000, 0x5aca420). The owner check looks at the first only.
4. All others name one token at +8, +0x20, +0x50 or +0x60; at or past the token count (state +0xb8) it is error 0xfa.
5. For every token 0x3c07600 is called on state +0xd8. A nonzero result gives error 0x191 with the text "action not allowed for outcome deploy" (0x25 bytes).

**Observed**: offsets, sizes, constants, error numbers, the text, call targets. **Inferred**: all type and field names. That a nonzero class marks a
token of an outcome market follows only from the error text.

**What the source shape shows.** The loop consumes the vector (`for token in tokens`). With a loop over a reference the vector stays in memory and the
two exits share one release. In the token arm the number is read after the allocation, so the arm binds the field by reference; the owner check
binds it by value. The closure of the pair collector captures the state, not the metadata inside it. The error type has 16-byte alignment (a 128-bit field): with
8-byte alignment the frame offsets move by 8 and the copy of the error uses unaligned moves.

**Build devices**: `#[inline(never)]` on the check and on a second user of the two collectors (`other_pairs`), a crate `classes` with a stand-in for 0x3c07600
(its body is not a model of the node's function), stand-in types with the observed offsets. The body is equal at 2, 4 and 16 codegen units; at 1 unit it is not.
One compiled function stands for the three node copies: they differ only in relocation fields.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 12 referenced symbols: 5 different body; 4 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<core::result::Result<core::convert::Infallible, node115_spot_to` | `0x277e390` | exact copy of node115-re004-deploy-drop-50f0280; every callee and data referent  (RE-001-node115-exact-copy-registration) | different body: 291 bytes built, 755 in the node |
| `core::ptr::drop_in_place::<core::result::Result<core::convert::Infallible, node115_spot_to` | `0x50f0280` | core::ptr::drop_in_place of shared Error on spot deployment cleanup (RE-004-deploy-drop-115) | different body: 291 bytes built, 755 in the node |
| `<alloc::vec::Vec<usize> as alloc::vec::spec_from_iter::SpecFromIter<usize, core::iter::ada` | `0x2358cb0` | same compiled body as node115-re004-deploy-pair-5b71b80, but 2 of 9 callee/data  (RE-001-node115-exact-copy-registration) | different body: 439 bytes built, 450 in the node |
| `<alloc::vec::Vec<usize> as alloc::vec::spec_from_iter::SpecFromIter<usize, core::iter::ada` | `0x5b71b80` | Validate token ids while collecting deployment pair (RE-004-deploy-pair-115) | different body: 439 bytes built, 450 in the node |
| `classes::Classes::class_of` | `0x3c07600` | Asset metadata for action admission class_token at (RE-010-node115-admission-spot-classes) | different body: 37 bytes built, 416 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-spot-token-class-check/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-spot-token-class-check/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
