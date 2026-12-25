# RE-002 #11389 #3929: functions of node #115 from the i11389-p12-reforacle-change-json harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `3ec973d625`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (3,966 bytes, 3,712 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2752bf0` | 1,184 | trading_state_encoders_one-committed | `<trading_state_encoders_one::trackers::ReferenceOracleConfigChange as serde_core::ser::Serialize>::serial` |
| `0x2753230` | 1,175 | trading_state_encoders_one-committed | `<trading_state_encoders_one::trackers::ReferenceOracleConfigChange as serde_core::ser::Serialize>::serial` |
| `0x41d03d0` | 432 | trading_state_encoders_one-u2 | `<rmp_serde::encode::Tuple<alloc::vec::Vec<u8>, rmp_serde::config::StructMapConfig<rmp_serde::config::Defa` |
| `0x4208860` | 1,175 | trading_state_encoders_one-committed | `<trading_state_encoders_one::trackers::ReferenceOracleConfigChange as serde_core::ser::Serialize>::serial` |

Builds: `trading_state_encoders_one-committed` is [RE-002-i11389-p12-reforacle-change-json](../RE-002-i11389-p12-reforacle-change-json/) `harness/Cargo.toml`, target `trading_state_encoders_one`, units as in its profile; `trading_state_encoders_one-u2` is [RE-002-i11389-p12-reforacle-change-json](../RE-002-i11389-p12-reforacle-change-json/) `harness/Cargo.toml`, target `trading_state_encoders_one`, its own crates at 2 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 28 referenced symbols: 20 equal body; 7 different body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::write_array_len::<alloc::vec::Vec<u8>>` | `0x3d50540` | rmp (0.8.14) _ZN3rmp6encode15write_array_len17he4dcf75171a79d51E (RE-002-node115-rmp-encode-link) | different body: 326 bytes built, 291 in the node |
| `rmp::encode::dec::write_f64::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e85a0` | rmp (0.8.14) _ZN3rmp6encode3dec9write_f6417h38c1c6714bcc6793E (RE-002-node115-rmp-encode-link) | different body: 414 bytes built, 417 in the node |
| `rmp::encode::str::write_str::<alloc::vec::Vec<u8>>` | `0x41c6610` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h21a3aa8f05e6cd09E (RE-002-node115-rmp-encode-link) | different body: 650 bytes built, 532 in the node |
| `rmp::encode::uint::write_uint::<alloc::vec::Vec<u8>>` | `0x25e9f10` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17heea0878d17249746E (RE-002-node115-rmp-encode-link) | different body: 926 bytes built, 901 in the node |
| `rmp::encode::uint::write_uint::<alloc::vec::Vec<u8>>` | `0x3d51450` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17heea0878d17249746E (RE-002-node115-rmp-encode-link) | different body: 926 bytes built, 901 in the node |
| `rmp::encode::uint::write_uint::<alloc::vec::Vec<u8>>` | `0x3d51450` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17heea0878d17249746E (RE-002-node115-rmp-encode-link) | different body: 906 bytes built, 901 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e9c70` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17hcdaeb6ecca4a11c8E (RE-002-node115-rmp-encode-link) | different body: 782 bytes built, 658 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i11389-p12-reforacle-change-json/harness/Cargo.toml
python3 -B research/work-items/RE-002-i11389-p12-reforacle-change-json-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
