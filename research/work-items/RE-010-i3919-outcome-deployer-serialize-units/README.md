# RE-010 #3929: functions of node #115 from the i3919-outcome-deployer-serialize harness at other codegen-unit counts

- Component: foundation; dependencies: none. Issues: #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `124a8de286`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,834 bytes, 1,713 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x275abc0` | 917 | deployer_ser-u12 | `<deployer_ser::Deployer as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<al` |
| `0x3c0af60` | 917 | deployer_ser-u12 | `<deployer_ser::Deployer as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<al` |

Builds: `deployer_ser-u12` is [RE-010-i3919-outcome-deployer-serialize](../RE-010-i3919-outcome-deployer-serialize/) `probe/Cargo.toml`, target `deployer_ser`, 12 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 12 referenced symbols: 7 different body; 5 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `deployer_ser::emit::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>>` | `0x226cf70` | serde library helper called by dex-registry encoders (RE-007-node115-dex-registry-identity-batch-5) | different body: 189 bytes built, 172 in the node |
| `deployer_ser::emit::<&mut rmp_serde::encode::Serializer<alloc::vec::Vec<u8>>>` | `0x419a5c0` | Direct serializer generic (vendored-crates, rde_core..ser..Serializer$GT$24seria (RE-010-i3912-direct-action-serializers) | different body: 189 bytes built, 172 in the node |
| `rmp::encode::str::write_str::<alloc::vec::Vec<u8>>` | `0x25e8bf0` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h3f249a222d9295f5E (RE-002-node115-rmp-encode-link) | different body: 532 bytes built, 650 in the node |
| `rmp::encode::uint::write_uint::<alloc::vec::Vec<u8>>` | `0x25e9f10` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17heea0878d17249746E (RE-002-node115-rmp-encode-link) | different body: 926 bytes built, 901 in the node |
| `rmp::encode::uint::write_uint::<alloc::vec::Vec<u8>>` | `0x3d51450` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17heea0878d17249746E (RE-002-node115-rmp-encode-link) | different body: 926 bytes built, 901 in the node |
| `<deployer_ser::L1Map<u64, u64> as serde_core::ser::Serialize>::serialize::<&mut rmp_serde:` | `0x2d56f40` | base L1Map<K, V> Serialize; compiled in the action-wire harness) (RE-010-i3912-action-serializers-rmp0814) | different body: 235 bytes built, 218 in the node |
| `<deployer_ser::L1Map<u64, u64> as serde_core::ser::Serialize>::serialize::<&mut rmp_serde:` | `0x469dcf0` | base L1Map<K, V> Serialize; compiled in the action-wire harness) (RE-010-i3912-action-serializers-rmp0814) | different body: 235 bytes built, 218 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-outcome-deployer-serialize/probe/Cargo.toml
python3 -B research/work-items/RE-010-i3919-outcome-deployer-serialize-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
