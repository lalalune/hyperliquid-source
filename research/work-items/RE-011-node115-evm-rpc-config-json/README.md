# JSON reader of the EVM RPC limits

- Component: evm-rpc; dependencies: none. Issues: #3922, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `83d8c2f0ab`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,658 bytes, 2,376 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x17080e0` | 2,658 | main | `JSON reader of EvmRpcConfig (serde_json StrRead, array or object, four defaults)` |

Builds: `main` is `harness/Cargo.toml`, 1 units.

Observed: 0x17080e0 (2,658 bytes) reads `struct EvmRpcConfig` from JSON text (serde_json, `StrRead`), as an array or an object. Fields in the order of the array: `max_concurrent_expensive_calls` (+0x8 of the result), `expensive_call_time_limit` (+0x10), `max_concurrent_get_logs_calls` (+0x18), `get_logs_time_limit` (+0x20). Word 0 of the result is the error flag. A missing field never gives an error: it takes 16, 0.15, 16 and 5.0. The two counts go through 0x1705bc0 and the two time limits through 0x17059e0, which refuses values below zero or not finite ("invalid Duration"). A repeated field is an error, an unknown field is skipped (0x16ff3c0).
Inferred: the names of the Rust types. The defaults are written as a default of the whole record; the code of the array form (default instead of `invalid length`) agrees with that. The unit of the time limits (seconds) is not visible in this function.
Harness: one crate of our own; all other crates come from crates.io.
Build devices, none of which says anything about the build of the node:
- One codegen unit.
- Further records and values read with the same reader (`Other`, `Third`, `Duration`, counts, strings, vectors, a map), so that the shared helpers stay functions of their own.
- Two users of the drop of `io::Error` in the module of the deserializer (`KeepIoDrop`), and the address of the reader taken once (`address`), so that it returns its result pointer.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the types of the other users.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 20 referenced symbols: 13 equal body; 5 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<std::io::error::Error>` | `0x1704360` | core (rustc-1.95.0-sysroot) _ZN4core3ptr42drop_in_place$LT$std..io..error..Error (RE-002-node115-wave20-alloc-drop-link) | different body: 170 bytes built, 206 in the node |
| `<usize as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<se` | `0x1705bc0` | serde_json (1.0.154) _ZN10serde_json2de21Deserializer$LT$R$GT$18deserialize_numb (RE-002-node115-json-number-visitors-link) | different body: 354 bytes built, 389 in the node |
| `<evm_rpc_config_reader::Duration as serde_core::de::Deserialize>::deserialize::<&mut serde` | `0x17059e0` | EvmRpcConfig Duration reader, finite nonnegative f64 via serde_json StrRead (RE-011-i3922-evm-rpc-relocations-wave3) | different body: 462 bytes built, 472 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x16ffc80` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-evm-rpc-config-json/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-evm-rpc-config-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
