# action-wire: both forms of the asset registration request, written into serde's buffered fields for JSON and MessagePack

- Component: action-wire; dependencies: none. Issues: #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `1b666c8e87`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (4,923 bytes, 4,418 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x46ada30` | 1,577 | main | `RegisterAssetRequest Serialize into serde Content, serde_json error` |
| `0x46ae060` | 1,705 | main | `RegisterAssetRequest Serialize into serde Content, MessagePack error` |
| `0x46b06a0` | 1,641 | main | `RegisterAssetRequest2 Serialize into serde Content, serde_json error` |

Builds: `main` is `harness/Cargo.toml`, 4 units.

## What the functions do

A registration request is part of an internally tagged action, so serde first writes it into `Content` and then writes the buffered fields behind the tag. The node has four copies of this step: two request types times two error types (`serde_json::Error` and `rmp_serde::encode::Error`). RE-005-i3912-register-asset2-content matched the second type with the MessagePack error (`0x46afc60`); this packet adds the other three.

| Function | Request (struct name in the node) | Error type | Only caller |
| --- | --- | --- | --- |
| `0x46ada30` | `RegisterAssetRequest` | `serde_json::Error` (a box; any error is passed on) | `0x467b4a0` |
| `0x46ae060` | `RegisterAssetRequest` | `rmp_serde::encode::Error` (24 bytes, `Ok` is the niche value `0x8000000000000004`) | `0x467a2c0` |
| `0x46b06a0` | `RegisterAssetRequest2` | `serde_json::Error` | `0x467c550` |

Fields, in the order in which they are written: `coin` at +0 (`UnvalidatedString` around `UnvalidatedCollection` around a string), `szDecimals` (one byte at +0x35), `oraclePx` at +0x18 (`Unvalidated` around `DecimalString`), `marginTableId` (u32 at +0x30, `Unvalidated` around `MarginTableId`), and one byte at +0x34: the first form has the boolean `onlyIsolated`, the second one the enum `marginMode` with the names `normal`, `noCross`, `strictIsolated`.

The writers of `marginTableId` (`0x45a5850` for JSON, `0x45a8050` for MessagePack) are functions of their own with two callers each, the two request types. This harness compiles both of them, and `0x46afc60`, to equal bodies as well; they are registered by other packets and are not counted here.

## What decided the match

- **The global allocator must be defined in another crate than the serializers.** If it is defined in the same crate, the compiler replaces `__rust_alloc(size, align)` by `_rjem_malloc(size)` before link-time optimization. A call with one argument less is 5 units cheaper for LLVM's inliner. The writer of `UnvalidatedString` then costs 245 (limit 250) and is built into the field writer, which becomes too large to be built into the request. With the allocator in another crate it costs 250, stays a call at first, and all fields except `marginTableId` end up in the request, as in the node.
- After the call that writes `marginTableId` the JSON copies test the returned error, although that call can never fail. This is the case when the type `MarginTableId` lives in another codegen unit than the field writer: its error path is still open when the return value is propagated. In the harness it shares a module with `MarginMode`.
- After the loop that drops the buffered fields the node loads the pointer of the vector again. This needs the drop of the vector in another codegen unit.

## Build devices

- Four codegen units for the harness crate. The functions `weigh` are fillers that nothing in the node corresponds to: they keep the modules of `MarginMode`, of `Anchor` and of `Vec` in units of their own.
- The crate `earlier` holds the allocator and one instance of `RawVec::<(&str, Content)>::grow_one`, which later crates share because it is never inlined.
- `Hip3Register` holds both requests, so that each serializer has a second user and stays a function of its own.
- The other payload types come from RE-005-i3912-register-asset2-content and are users of the shared helpers.

## Names

The struct names, wrapper names and field names are strings of the node. Module names, `Anchor` and the enum of payloads are ours.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 9 equal body; 2 static or table; 2 not compiled by this harness; 1 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | `0x43bc0c0` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one17h9 (RE-002-node115-vecdeque-growth-link) | different body: 88 bytes built, 100 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-register-asset-content-json/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-register-asset-content-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
