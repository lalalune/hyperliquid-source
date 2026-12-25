# Registration of a validator (0x36c8a10)

- Component: staking; dependencies: none. Issues: #3928.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b94ebbe2e0`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,469 bytes, 2,346 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x36c8a10` | 2,469 | main-u16 | `staking register_validator: key signature, typed signature of the signer, new row of the validator map (0x36c8a10)` |

Builds: `main-u16` is `harness/Cargo.toml`, 16 units.

The function behind action arm 16 (register_validator). It takes the staking state, the calling user, the action and the chain, and returns a 112-byte error enum through a pointer.

Observed in the node code:
- action: +0x00 64-byte Ed25519 signature, +0x40 32-byte validator key, +0x60 r, +0x80 s, +0xa0 v, +0xa8 nonce, +0xb0 20-byte address of the signer. State: +0x20 the validator map, +0x68 a BTreeSet of 32-byte keys.
- order: key not in the set, or not a curve point: 0x98. The Ed25519 signature over the text VALIDATOR_JOIN + nonce does not verify: 0x9a. Then Keccak-256 of the ABI encoding of (key, "VALIDATOR_JOIN", nonce) is the connection id of a typed Agent message (source "a" on chain 3, else "b"; chain id 1337). Digest or recovery fails: 0x7e with the boxed error. Recovered address differs from the one in the action: 0x12e. Key already in the map: 0x97. Else a new 72-byte row {map with the one entry user -> 1, user, signer} is inserted; 0x1a2 is the tag of Ok.
- the error enum: tags as stated; the size of 112 bytes is modelled by one more variant (0x1a1).

What the exact body needed (each is a statement about this model, not proof of the original source):
- `match` for the parsed key and a `let` for the hash (stack slots), `into_bytes()` on the signed text (its capacity is kept in a register), a `bool` result of the map match (one store of the error tag for both ends), a block expression for the inner BTreeMap.
- the comparison with a copy of the address in the action. The copy is optimized away, but its 20-byte slot stays: the frame of the node is 16 bytes larger than without it.

Build devices: codegen-units = 1 for ed25519-consensus (else `VerificationKey::verify` is inlined) and for tiny-keccak (else the generic sponge is called instead of the `Hasher` methods); `#[inline(never)]` on the map's entry, insert_entry, into_mut and the conversion from BTreeMap, on the typed digest and on the recovery. The map is a copy of src/node115-base/src/l1_map.rs with those attributes and the conversion added. `recover::curve` is a stand-in with the signature of 0x1536a90; its body is not a claim. The library callees are matched in other packets. Behaviour was described before by RE-008-i3928-register-validator-emulation-115.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 25 referenced symbols: 15 equal body; 5 different body; 2 not compiled by this harness; 2 import; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<node115_register_validator::l1_map::VacantEntry<node115_register_validator::staking::Vali` | `0x3f1a200` | Validator map vacant insertion (RE-010-node115-validator-vacant) | different body: 194 bytes built, 213 in the node |
| `<node115_register_validator::l1_map::L1Map<primitive_types::H160, u64> as core::convert::F` | `0x3bcbde0` | staking l1map_from_iter_btree_u64 complete function (RE-008-node115-staking-identity-batch-25) | different body: 177 bytes built, 387 in the node |
| `<u64 as core::fmt::Display>::fmt` | `0x44e61c0` | core::fmt 20-byte field display [FDE twin of; relocation destinations unverified (RE-001-i3906-foundation-relocations-wave3) | different body: 266 bytes built, 51 in the node |
| `<node115_register_validator::agent::Agent as node115_register_validator::agent::Typed>::di` | `0x46e1cb0` | action-wire Agent typed digest and error conversion (RE-010-node115-action-signer-entry) | different body: 1396 bytes built, 1380 in the node |
| `recover::curve` | `0x1536a90` | action-wire compact signature recovery (RE-010-node115-action-public-recovery) | different body: 128 bytes built, 1247 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-register-validator/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-register-validator/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
