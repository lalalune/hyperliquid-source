# Transfer of a frozen user's spot balance to the EVM side of a token: the three copies

- Component: assets; dependencies: none. Issues: #3908 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7ca5c23887`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (4,086 bytes, 3,930 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c58320` | 1,362 | main-u4 | `EVM transfer of a frozen user balance by the token deployer, direct copy (0x2c58320)` |
| `0x55ce1c0` | 1,362 | main-u4 | `EVM transfer of a frozen user balance by the token deployer, timed copy (0x55ce1c0)` |
| `0x55ce720` | 1,362 | main-u4 | `EVM transfer of a frozen user balance by the token deployer, recording copy, wider state (0x55ce720)` |

Builds: `main-u4` is `harness/Cargo.toml`, 4 units.

**What the function does.** `fn(out, state: &State, signer: &[u8; 20], user: &[u8; 20], token: usize) -> Result<(), L1Error>`. The handlers of
`deployer_send_to_evm_for_frozen_user` (0x285f290 and 0x2c19a40 for 0x2c58320) call it. It sends the whole balance of a frozen user to the EVM side of a token:

1. The deployer of the token (row of 0x158 bytes, `Option<[u8; 20]>` at +0x142) must be the signer, otherwise error 0xef. For an active validator (0x36c8430) or the
   zero address the token must have no deployer. This is the check of RE-004-node115-spot-deployer-check.
2. The user must be in the ordered set at +0x10 of the token row, otherwise error 0x170.
3. The destination is `0x20`, eleven zero bytes and the token number as eight big-endian bytes; for the native token (`Option<usize>` at state +0x80) it is twenty bytes `0x22`.
4. The amount is the first word of the user's row for this token: the user is looked up in the index map at state +0x3f0 (0x4716cc0; without a row a
   lazily made empty value is used), the token in the user's ring-or-tree map. Without a row the amount is 0.
5. A record of 0xc8 bytes with user, destination, token, amount and `Some(signer)` goes to the transfer function (0x2bfd360 and its copies). Its error is returned; of its result only a text or byte
   vector is dropped.

0x2c58320 and 0x55ce1c0 (timed handlers 0x534bb70 and 0x554e270) read the state with the validator set at +0x3f08, 0x55ce720 (recording handlers 0x534bc00 and 0x5544ab0) the wider one with +0x4a78.

**Observed**: offsets, sizes, constants, error numbers, call targets, the panic location `l1/src/spot_meta.rs:119:33`. **Inferred**: all names. "Frozen" follows from the names of the
calling handlers.

**What the source shape shows.** The model passes the state as `&`; that is a property of the model only, `&mut` was not ruled out.
The big-endian number is made before the zeroed address and the first byte is written last. The transfer record declares user, destination, token,
amount and signer before its three tagged fields, and rustc's own layout gives the observed offsets.

**Build devices**: a module of its own for the function (in one module with its helpers the owner check has another shape), `#[inline(never)]` on the function and on the stand-ins of its callees, tests of a type's size in `balance_of` (they vanish after instantiation and keep rustc's MIR inliner away), a crate
`staking` with the validator test, stand-in types with the observed offsets, one generic source for both layouts. The body of `send` does not model the node's function, and variants 1 to 12 of the error only give its drop
glue some size.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 6 different body; 2 equal body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `node115_frozen_user_transfer::transfer::send::<15048>` | `0x2bfd360` | nothing | different body: 162 bytes built, 12538 in the node |
| `node115_frozen_user_transfer::transfer::send::<15048>` | `0x54e9610` | nothing | different body: 162 bytes built, 12535 in the node |
| `node115_frozen_user_transfer::transfer::send::<17976>` | `0x54e6510` | nothing | different body: 162 bytes built, 12535 in the node |
| `node115_frozen_user_transfer::transfer::ring_search` | `0x45584b0` | alloc collection VecDeque::binary_search_by emitted for L1 map (RE-001-node115-foundation-map-search) | different body: 5 bytes built, 289 in the node |
| `node115_frozen_user_transfer::transfer::user_row` | `0x4716cc0` | indexmap (2.7.1) _ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$3get17h5ca06024f73ed (RE-002-node115-indexmap-key-link) | different body: 5 bytes built, 205 in the node |
| `staking::Staking::is_active_validator` | `0x36c8430` | staking is_active_validator complete function (RE-009-i3928-staking-relocations-wave2-115) | different body: 81 bytes built, 838 in the node |

Panic locations in first-party files: the node names `l1/src/spot_meta.rs:119:33`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-frozen-user-transfer/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-frozen-user-transfer/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
