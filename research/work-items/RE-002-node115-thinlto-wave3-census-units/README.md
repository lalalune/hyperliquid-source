# RE-002 #11389 #3929: functions of node #115 from the thinlto-wave3-census harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `724f3d1641`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,706 bytes, 1,578 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x26fdcd0` | 856 | thinlto_w3_alloy25-u6 | `<alloy_rpc_types_eth::filter::ValueOrArray<core::option::Option<alloy_primitives::bits::address::Address>` |
| `0x26fe030` | 850 | thinlto_w3_alloy25-u6 | `<alloy_rpc_types_eth::filter::ValueOrArray<core::option::Option<alloy_primitives::bits::fixed::FixedBytes` |

Builds: `thinlto_w3_alloy25-u6` is [RE-002-node115-thinlto-wave3-census](../RE-002-node115-thinlto-wave3-census/) `w3_alloy25/Cargo.toml`, target `thinlto_w3_alloy25`, 6 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 9 equal body; 3 different body; 1 same length; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x26ae950` | same compiled body as node115-fp-i3922-jsonrpc-result-drop-174e3c0, but 4 of 13  (RE-001-node115-exact-copy-registration) | different body: 529 bytes built, 417 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x26fc990` | nothing | different body: 2750 bytes built, 2782 in the node |
| `<serde_json::error::Error as serde_core::de::Error>::custom::<&str>` | `0x2e322d0` | serde_json (1.0.154) _ZN66_$LT$serde_json..error..Error$u20$as$u20$serde_core..d (RE-002-node115-serde-json-helper-link) | different body: 110 bytes built, 123 in the node |
| `<alloy_rpc_types_eth::filter::ValueOrArray<core::option::Option<alloy_primitives::bits::fi` | `0x26fe390` | alloy-rpc-types-eth (2.1.1) _ZN98_$LT$alloy_rpc_types_eth..filter..ValueOrArray$ (RE-002-node115-thinlto-constant-references) | same length, 1 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-thinlto-wave3-census/w3_alloy25/Cargo.toml
python3 -B research/work-items/RE-002-node115-thinlto-wave3-census-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
