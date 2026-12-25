# RE-010 #3929: functions of node #115 from the i3919-perp-user-state-serialize harness at other codegen-unit counts

- Component: foundation; dependencies: none. Issues: #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `39a070f6dc`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,125 bytes, 1,000 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x274d690` | 1,125 | perp_user_state_ser-u6 | `<perp_user_state_ser::PerpUserState as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::S` |

Builds: `perp_user_state_ser-u6` is [RE-010-i3919-perp-user-state-serialize](../RE-010-i3919-perp-user-state-serialize/) `probe/Cargo.toml`, target `perp_user_state_ser`, its own crates at 6 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 9 equal body; 5 different body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e8750` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17hd6065b10f889bfd1E (RE-002-node115-rmp-encode-link) | different body: 1270 bytes built, 1184 in the node |
| `rmp::encode::sint::write_sint::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e92f0` | rmp (0.8.14) _ZN3rmp6encode4sint10write_sint17he279c6ace96c6723E (RE-002-node115-rmp-encode-link) | different body: 2216 bytes built, 2233 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e9c70` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17hcdaeb6ecca4a11c8E (RE-002-node115-rmp-encode-link) | different body: 1941 bytes built, 658 in the node |
| `<perp_user_state_ser::l1_map::L1Map<perp_user_state_ser::Date, perp_user_state_ser::AddCro` | `0x2e3aa40` | foundation L1Map<24B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1897 bytes built, 407 in the node |
| `<perp_user_state_ser::l1_map::L1Map<perp_user_state_ser::Perp, perp_user_state_ser::Positi` | `0x2e3a8a0` | foundation L1Map<72B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1976 bytes built, 407 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-i3919-perp-user-state-serialize/probe/Cargo.toml
python3 -B research/work-items/RE-010-i3919-perp-user-state-serialize-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
