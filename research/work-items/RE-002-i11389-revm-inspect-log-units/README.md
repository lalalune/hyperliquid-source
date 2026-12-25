# RE-002 #11389 #3929: functions of node #115 from the i11389-revm-inspect-log harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c18f038441`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,897 bytes, 3,644 equal without masking) equal functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x432db20` | 1,299 | hl_node115_revm_w18_bin-committed | `revm_interpreter::instructions::host::extcodecopy` |
| `0x432e040` | 1,299 | hl_node115_revm_w18_bin-committed | `revm_interpreter::instructions::host::extcodecopy` |
| `0x4f01dc0` | 1,299 | hl_node115_revm_w18_bin-committed | `revm_interpreter::instructions::host::extcodecopy` |

Builds: `hl_node115_revm_w18_bin-committed` is [RE-002-i11389-revm-inspect-log](../RE-002-i11389-revm-inspect-log/) `harness/Cargo.toml`, target `hl_node115_revm_w18_bin`, units as in its profile.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 11 equal body; 3 static or table; 2 different body; 2 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `revm_interpreter::instructions::host::load_account` | `0x4f02780` | nothing | different body: 374 bytes built, 639 in the node |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5bde820` | alloc::sync::Arc<T,A>::drop_slow for REVM Bytecode candidate (RE-002-node115-tokio-revm-bytecode-arc) | different body: 261 bytes built, 273 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`bytes/src/bytes.rs`, `revm-interpreter/src/instructions/host.rs`, `revm-interpreter/src/interpreter/shared_memory.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-i11389-revm-inspect-log/harness/Cargo.toml
python3 -B research/work-items/RE-002-i11389-revm-inspect-log-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
