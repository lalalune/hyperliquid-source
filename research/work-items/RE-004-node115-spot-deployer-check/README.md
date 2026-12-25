# Who may run a spot deploy action: the two copies of the owner check that the exchange handlers call

- Component: assets; dependencies: none. Issues: #3908 #3920 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `910734be92`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,572 bytes, 1,472 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x55cee20` | 786 | main-u2 | `Spot deploy owner check, state with the validator set at +0x4a78: the deployer of the named token must be the signer (0x55cee20)` |
| `0x55cf140` | 786 | main-u2 | `Spot deploy owner check, state with the validator set at +0x3f08: the deployer of the named token must be the signer (0x55cf140)` |

Builds: `main-u2` is `harness/Cargo.toml`, 2 units.

**What the function does.** `fn(out, state: &State, user: &[u8; 20], action: &SpotDeployAction) -> Result<(), L1Error>`. The spot deploy handlers
call it first: 0x5439240 (recording wrapper 0x5545b30, router 0x55faa80) calls 0x55cee20, 0x5439d70 (timed wrapper 0x550ee90, router 0x55f99b0)
calls 0x55cf140. The two bodies differ only in the place of the validator set in the state: +0x4a78 in 0x55cee20, +0x3f08 in 0x55cf140.

The action is an enum of sixteen variants whose tag lies in the capacity niche of variant 8. By variant number:

1. 0, 1 and 4 name no existing token: success.
2. 10: some token of the spot metadata (rows of 0x158 bytes, `Vec` at state +0xa8) must have this user as its deployer (`Option<[u8; 20]>` at +0x142).
   Otherwise error 0xee with the text "deployer has not deployed a spot token".
3. 5 names a pair at +0x48: error 0x154 from 0xccccccccccccccc (`usize::MAX / 20`) up, error 0x66 above 9,999 or past the pairs (rows of 0x20 bytes, `Vec` at
   state +0x90), both with the number. The check goes on with the first token of the pair.
4. All others name a token at +8, +0x20, +0x50 or +0x60 of the action; past the token rows it is error 0xfa.
5. For the token found this way the deployer must equal the user, otherwise error 0xef. If the user is an active validator (0x36c8430) or the zero address,
   the deployer must be absent instead: a validator can act on tokens that have no deployer, but not on tokens of other people.

**Observed**: offsets, sizes, constants, error numbers, the text, call targets, the panic locations `l1/src/spot_meta.rs:119:33` (`unwrap` of a row lookup) and
`590:25` (index of a pair). **Inferred**: all type and field names; "deployer" follows from the error text and from the handlers.

**What the source shape shows.** The token is put into a one-element vector which a loop consumes, although every action names at most one token. The
allocation of variant 5 stays a call to `box_new_uninit` because that arm is rare (one of sixteen), while the one of the token arm is inlined. Each test is
a method of its own with `?`; two tests joined with `and_then` give one common error block, the node has two. The row lookup inside the loop of variant 10 keeps its
range check, so the lookup came from another codegen unit or crate.

**Replaces** the unequal 759-byte candidates of RE-004-i3908-p02v-assets-near-miss-extents for both addresses. They are kept in the records as `prior_candidate`.

**Build devices**: `#[inline(never)]` on the check and on a second user of the allocation helper (`other_vectors`, without it the constant layout is
propagated into the helper), a crate `staking` with the validator test, stand-in types with the observed offsets, one generic source for both layouts. The bodies are equal at
2 to 16 codegen units.

**Open**: 0x2c58950, the third copy (786 bytes, called by 0x2948700), has the same 181 instructions, but two cold blocks at its end (allocation error, `unwrap` in the
loop of variant 10) are in the other order. It is not registered here.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 3 equal body; 2 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `alloc::boxed::box_new_uninit` | `0x543bf40` | alloc rustc 1.95.0 _RNvNtCslNYArtu3iFV_5alloc5boxed14box_new_uninit (RE-002-node115-part-vendored-crates-13-box-new-uninit) | different body: 70 bytes built, 44 in the node |
| `staking::Staking::is_active_validator` | `0x36c8430` | staking is_active_validator complete function (RE-009-i3928-staking-relocations-wave2-115) | different body: 81 bytes built, 838 in the node |

Panic locations in first-party files: the node names `l1/src/spot_meta.rs:119:33`, `l1/src/spot_meta.rs:590:25`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-spot-deployer-check/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-spot-deployer-check/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
