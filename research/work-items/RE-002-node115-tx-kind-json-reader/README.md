# JSON reader of an optional contract address (TxKind), second copy

- Component: foundation; dependencies: vendored-crates. Issues: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `9ca63c36f2`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (438 bytes, 422 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3f865a0` | 438 | main | `<alloy_primitives::common::TxKind as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>` |

Builds: `main` is `harness/Cargo.toml`, 2 units.

Observed: 0x3f865a0 skips white space and looks at the next byte. If it is `n` it reads the rest of `null` and returns the tag 0; a wrong letter gives error code 9, an early end error code 5, both through `Deserializer::error` (0x3ef3450). In every other case it calls 0x3d41ee0, the known reader of a 20-byte fixed array, and returns the tag 1 with the 20 bytes. An error is returned as one pointer. The six calls sit in the readers 0x3ff4fb0 (two), 0x3fdcc90 (two) and 0x40d0530 (two), the known JSON readers of the legacy, EIP-2930 and EIP-1559 transaction records.
The matched first copy 0x26e5b70 (435 bytes) returns the address of the result in `rax`; the second copy has no `mov rax, rbx` and therefore returns in two places. LLVM removes the returned pointer when no user of the function can be outside its module or read the value, so here all callers were compiled in the codegen unit of the function.
Inferred: the name. The matched first copy was compiled from alloy-primitives; its `TxKind::deserialize` is `Ok(Option::<Address>::deserialize(d)?.into())`.
Harness: `src/wire.rs` holds the three transaction records and a stand-in for `TxKind` with the same rule, taken from the crate of RE-011-node115-evm-json-readers (this project). The primitive types (`Address`, `B256`, quantities) come unchanged from the crate `p` of that packet, serde_json 1.0.152 from the vendored sources. The symbol of the equal body is `<PhantomData<TxKind> as DeserializeSeed>::deserialize`, into which the optimizer inlined `TxKind::deserialize`; the field readers of the records call it.
Build devices: 2 codegen units, and a filler method on `Address` (`Weight`) that makes the unit of the primitive types so large that everything else shares the other unit. With one unit the copy of the 20 bytes is shorter (400 bytes), with 3 or more the reader is not in the unit of its callers (435 bytes, the code of the first copy). The filler and the unit count say nothing about the build of the node.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the three callers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 3 referenced symbols: 2 different body; 1 equal body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alt_evm_primitives::FixedBytes<20> as serde_core::de::Deserialize>::deserialize::<&mut se` | `0x3d41ee0` | <alloy_primitives::bits::fixed::FixedBytes<20> as serde_core::de::Deserialize>:: (RE-001-node115-fixed-bytes-readers-units) | different body: 1514 bytes built, 1650 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::error` | `0x3ef3450` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$5error17hffb90492f3ae96ceE (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 71 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-tx-kind-json-reader/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-tx-kind-json-reader/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
