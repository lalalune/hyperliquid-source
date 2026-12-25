# RE-002 #11389 #3929: functions of node #115 from the i11389-alloy-vec-f64-entry-p10 harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2974a6ba37`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,700 bytes, 1,531 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x22aaff0` | 1,700 | evm_rpc_api-u3 | `serde_core::de::impls::<impl serde_core::de::Deserialize for core::option::Option<T>>::deserialize` |

Builds: `evm_rpc_api-u3` is [RE-002-i11389-alloy-vec-f64-entry-p10](../RE-002-i11389-alloy-vec-f64-entry-p10/) `Cargo.toml`, target `evm_rpc_api`, its own crates at 3 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 13 equal body; 4 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `serde_json::de::Deserializer<R>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `serde_json::de::Deserializer<R>::error` | `0x1d77b20` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$5error17hffb90492f3ae96ceE (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 71 in the node |
| `<alloy_primitives::bytes_::serde::<impl serde_core::de::Deserialize for alloy_primitives::` | `0x26918d0` | <<family_b::spot_evm::AlloyBytes as serde_core::de::Deserialize>::deserialize::B (RE-002-node115-serde-family-b) | different body: 461 bytes built, 476 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i11389-alloy-vec-f64-entry-p10/Cargo.toml
python3 -B research/work-items/RE-002-i11389-alloy-vec-f64-entry-p10-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
