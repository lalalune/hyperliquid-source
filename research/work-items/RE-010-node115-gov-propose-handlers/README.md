# Governance proposal handler: the three copies that the action dispatchers call

- Component: action-dispatch; dependencies: none. Issues: #3924 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d8dea0c282`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,462 bytes, 3,308 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2484830` | 1,154 | main-u4 | `Governance proposal handler (arm 49), direct copy: mode, native token, supply and text length checks, then the proposal creator (0x2484830)` |
| `0x59daa80` | 1,154 | main-u2 | `Governance proposal handler (arm 49), timed copy: mode, native token, supply and text length checks, then the proposal creator (0x59daa80)` |
| `0x59daf10` | 1,154 | main-u2 | `Governance proposal handler (arm 49), recording copy, wider state: mode, native token, supply and text length checks, then the proposal creator (0x59d` |

Builds: `main-u4` is `harness/Cargo.toml`, 4 units; `main-u2` is `harness/Cargo.toml`, 2 units.

**What the function does.** `fn(out, action: &ProposeAction, user: &[u8; 20], state: &mut State) -> Result<Reply, L1Error>`: the handler of the governance proposal
action (arm 49). The behaviour was already read in RE-010-node115-gov-propose-entry; this packet adds the compiled bodies. The steps:

1. The mode byte of the state (+0xb9a, in the wider state +0x170a) equal to 3: error 0x91.
2. If the first word of the state is 1, 0x421dc00 computes a 32-byte identifier from the mode and the words at +0x28 and +8; otherwise it is zero.
3. The flag at +0x80 says whether the native token (+0x88) exists; without it error 0x10a.
4. 0x3c47b60 returns a value (0x38 bytes in the model): a vector of 32-byte rows, which is only dropped here, and at +0x28 the number that goes into the proposal.
5. The title may have at most 100 bytes and the description at most 1,000, otherwise error 0x158. Both are copied.
6. 0x3c348b0 takes the staking state (+0xd88, in the wider state +0x18f8) and the proposal of 0x80 bytes. Success gives reply 0xb with the identifier.

The three copies: 0x2484830 (called by 0x2bdbaa0 and 0x2c1f910), 0x59daa80 and 0x59daf10 (wider state).

**Observed**: offsets, sizes, constants, error numbers, call targets, the order of loads and stores. **Inferred**: all names, and which fields the unread bytes hold.

**What the source shape shows.**

- The result is a `Result<Reply, L1Error>` with the error in the free tag 0xf of a reply of fifteen variants, and every step ends in `?`. With an ordinary
  error variant and `return Reply::Error(e)` the copy of the error after step 4 has another shape.
- The native token goes through `ok_or(error)?` inside the argument list of the supply call: the error is built before the test and dropped when the token exists.
- The proposal stores its fields in the order of declaration: time, mode, user, identifier, title, description, kind, supply. rustc's own layout of a struct declared
  in this order gives the observed offsets.
- The copies 0x59daa80 and 0x2484830 differ only in the places of two spilled values, which is a tie in the register allocator. Here one source gives the first form
  at 4 and more units and the second at 2.

**Build devices**: unit counts (4 for 0x2484830, 2 for the other two; at 2 units the first one is not equal), `#[inline(never)]`, a macro that puts the same generic handler into three modules, tests of a type's size in three
small helpers (`fat!`) which vanish after instantiation and keep rustc's MIR inliner from inlining them, a crate `lower` with stand-ins for the callees of other crates, and stand-in types with the observed
offsets. The bodies of `supply`, `propose` and `event_hash` do not model the node's functions, and the variants 1 to 12 of the error only give its drop glue some size.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 10 referenced symbols: 5 different body; 2 not compiled by this harness; 1 equal body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<lower::err::L1Error>` | `0x2436940` | Action wire error_drop error drop copy (c2436940 copy) at (RE-010-node115-error-drop-copies) | different body: 892 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<lower::err::L1Error>` | `0x5951270` | ABCI action check result cleanup, inlined inner dispatch (RE-009-abci-check-drop) | different body: 873 bytes built, 815 in the node |
| `node115_gov_propose_handlers::propose::event_hash` | `0x421dc00` | L1 transaction hash from chain, height, index and sub-index: ABI or MessagePack  (RE-001-l1-tx-hash-421dc00) | different body: 37 bytes built, 1393 in the node |
| `lower::supply` | `0x3c47b60` | nothing | different body: 251 bytes built, 2446 in the node |
| `lower::propose` | `0x3c348b0` | staking propose complete function (RE-008-node115-staking-identity-batch-16) | different body: 259 bytes built, 1818 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-gov-propose-handlers/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-gov-propose-handlers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
