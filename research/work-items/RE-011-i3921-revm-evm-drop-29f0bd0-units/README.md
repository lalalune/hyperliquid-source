# RE-011 #11389 #3929: functions of node #115 from the i3921-revm-evm-drop-29f0bd0 harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2e0beec246`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (726 bytes, 710 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4f00c30` | 726 | re11_host_sstore_115-u2 | `<revm_context::context::Context<revm_context::block::BlockEnv, revm_context::tx::TxEnv, revm_context::cfg` |

Builds: `re11_host_sstore_115-u2` is [RE-011-i3921-revm-evm-drop-29f0bd0](../RE-011-i3921-revm-evm-drop-29f0bd0/) `harness/Cargo.toml`, target `re11_host_sstore_115`, its own crates at 2 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 3 referenced symbols: 2 different body; 1 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `revm_context_interface::journaled_state::account::JournaledAccount<DB,ENTRY>::sload_concre` | `0x433bcf0` | nothing | different body: 1307 bytes built, 2265 in the node |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bc980` | alloc (1.95.0) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h57cba4dc0bfaa62 (RE-002-node115-rawvec-layout-link) | different body: 38 bytes built, 100 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-i3921-revm-evm-drop-29f0bd0/harness/Cargo.toml
python3 -B research/work-items/RE-011-i3921-revm-evm-drop-29f0bd0-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
