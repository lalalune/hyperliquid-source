# staking, risk: MessagePack writers of a governance proposal and of a position's leverage

- Component: risk, staking; dependencies: none. Issues: #3928 #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e0e3f0f946`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,838 bytes, 1,717 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x241d410` | 952 | main | `Governance proposal Serialize, MessagePack, owned buffer` |
| `0x25d6c20` | 886 | main | `Leverage Serialize, MessagePack, owned buffer (second copy)` |

Builds: `main` is `harness/Cargo.toml`, target `trading_state_encoders_one`, 2 units, flags `['--cfg=leverage']`.

## What the functions do

- `0x241d410` writes one governance proposal with rmp-serde, as a map or an array of seven fields: `title` (string at +0), `description` (string at +0x18), `end` (a time at +0x58, through `0x226cf70`), `votes` (a map at +0x30, through `0x2d57390`), `proposer` (20 bytes at +0x64, through `0x24a5850`), `quorum` and `category` (through the field writers `0x2459ba0` and `0x245a590`). Its only caller is `0x21fbc60`, the writer of a sequence.
- `0x25d6c20` writes the leverage of a position: an enum with the arm of cross margin (one integer) and the arm of isolated margin (an integer and a signed amount). Its only caller is the position writer `0x2d1a700`. It is the second copy of `0x4209d60`, which RE-002-node115-harness-rematch-map-writers matched.

## What decided the match

- The proposer is the bare 20-byte type. A newtype around it, as for the voters, gives 968 bytes: its writer goes through `serialize_newtype_struct`.
- `0x24a5850`, the writer of the 20-byte type, is a function of its own in the node, so its model here is `#[inline(never)]`.
- `0x25d6c20` returns the pointer to its result. LLVM drops that when every call comes from the function's own codegen unit; one use of its address in `main` keeps it.

## Build devices

- The harness is the one of RE-002-node115-trading-state-encoders (the saved state as a library of derived writers), with the three changes above. Its other records are the users of the shared rmp-serde helpers.
- Two codegen units for the harness package.

## Names

The field names are strings of the node. The names of types and modules are descriptive.

## Ownership

The proposal belongs to the staking state: its twin for the other buffer type (`0x241d7d0`), its JSON writer (`0x241d1b0`) and its reader (`0x18344d0`) are registered as staking. RE-008-i3928-staking-proposal-owned studied `0x241d410` before. The leverage belongs to risk, like its caller `0x2d1a700` and the other functions of that type (`0x25eb590`, `0x25ebc80`, `0x1dfcc40`).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 9 referenced symbols: 7 different body; 2 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::str::write_str::<alloc::vec::Vec<u8>>` | `0x25e8bf0` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h3f249a222d9295f5E (RE-002-node115-rmp-encode-link) | different body: 532 bytes built, 650 in the node |
| `rmp::encode::sint::write_sint::<alloc::vec::Vec<u8>>` | `0x25e8e80` | rmp (0.8.15) _ZN3rmp6encode4sint10write_sint17h8af0932ece30e432E (RE-002-node115-rmp-encode-link) | different body: 1108 bytes built, 1127 in the node |
| `rmp::encode::uint::write_uint::<alloc::vec::Vec<u8>>` | `0x25e9f10` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17heea0878d17249746E (RE-002-node115-rmp-encode-link) | different body: 906 bytes built, 901 in the node |
| `<trading_state_encoders_one::l1_map::L1Map<trading_state_encoders_one::User, trading_state` | `0x2d57390` | L1Map serializer (RE-008-node115-staking-record-writers) | different body: 1362 bytes built, 222 in the node |
| `<rmp_serde::encode::Compound<alloc::vec::Vec<u8>, rmp_serde::config::StructMapConfig<rmp_s` | `0x245a590` | MessagePack GovCategory owned field (RE-005-gov-propose-2407a90) | different body: 939 bytes built, 936 in the node |
| `<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>> as serde_core::ser::Serializer>::` | `0x226cf70` | serde library helper called by dex-registry encoders (RE-007-node115-dex-registry-identity-batch-5) | different body: 448 bytes built, 172 in the node |
| `<trading_state_encoders_one::H160 as serde_core::ser::Serialize>::serialize::<&mut rmp_ser` | `0x24a5850` | primitive-types (0.12.2) _ZN15primitive_types5serde78_$LT$impl$u20$serde_core..s (RE-002-i3929-vendor-peer-relocations) | different body: 113 bytes built, 114 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-governance-proposal-rmp/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-governance-proposal-rmp/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
