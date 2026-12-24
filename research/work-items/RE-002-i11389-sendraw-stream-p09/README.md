# RE-002 #11389: serde_json StreamDeserializer::next for the eth_sendRawTransaction bytes parameter (node #115, 0x16fd060)

- Component ID: `foundation`, dependency `vendored-crates` (serde_json 1.0.152 generic, instantiated by the evm-rpc write forwarder; same tagging as the sibling `StreamDeserializer` windows of `RE-011-i3922-evm-rpc-server-macro`)
- Target release and full SHA-256: Linux x86-64 hl-node 115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: project-authored harness (MIT) in `harness/`: a bin crate named `evm_rpc` whose module `evm_write_forwarder` holds a `#[rpc(server, namespace = "eth")]` trait with one method `sendRawTransaction(bytes: Bytes) -> RpcResult<serde_json::Value>` and a placeholder body, expanded by the published jsonrpsee 0.26.1 macro; serde_json 1.0.152 (`raw_value`, `unbounded_depth`), alloy-primitives 1.6.1, tikv-jemallocator 0.6.0, rustc 1.95.0 (59807616e 2026-04-14)
- Claim status: observation (complete-FDE byte comparison against an independently compiled body, relocation destinations, callers) plus the inferences and unknowns below
- Scope: one window, 0x16fd060..0x16fd254 (500 B), from the lead list of the vendored-crates module (its allocation label, a tokio-native-tls `StartedHandshakeFuture` poll, was a neighbour's label, not this function)

## Question

What is the unregistered 500-byte FDE at 0x16fd060, and can its bytes be rebuilt from source?

## Evidence (observations, static only)

- Body: skips JSON whitespace (bit mask 0x100002600), notes whether the next byte is `"`, `[` or `{` (a self-delimiting value), stores the byte offset, calls 0x1702c60, and on success checks the end of the value through a jump table over bytes 9..0x5d, failing with error code 0x16 through `Error::syntax`. On error it truncates the input slice (`set_failed`; panic path `slice_index_fail`). This is serde_json's `<StreamDeserializer<R, T> as Iterator>::next`. The value is four words dropped through a `bytes::Bytes` vtable (`call [rax+0x20]`), and 0x1702c60 is registered as `PhantomData<AlloyBytes>::deserialize` for serde_json, so T is `alloy_primitives::Bytes`.
- Only caller: 0x173f540 (1127 B, unregistered, lead list). It references "Invalid params. Expected one of '[', ']' or ',' but found " and calls 0x173f9b0 (`jsonrpsee_types::params::invalid_params`, registered), so it is jsonrpsee-types `ParamsSequence::next_inner::<Bytes>`. Its caller is 0x16b3dd0, registered as the evm-rpc write-forwarder `eth_sendRawTransaction` request poll (`evm_rpc/src/evm_write_forwarder.rs:15`). The same poll calls 0x1707920 (`ParamsObject` visitor for `bytes`), the other branch of the macro's parameter parsing.
- Landing pad: the node spills the error to the stack and calls 0x1704430, a 103-B `drop_in_place::<serde_json::Error>` that takes `&mut Error` and has the `ErrorImpl` drop inlined. 0x1704430 is address-taken: it is the drop entry of the `dyn Debug` vtable 0x640bf68 (size 8, align 8, `<serde_json::Error as Debug>::fmt`), which only 0x17019e0 (`MethodResponse::response::<T>`, registered) references. The `StreamDeserializer` instances of the main eth trait (0x1d6b1f0 and following) call a 62-B copy that takes the box pointer instead.

## Method

`build.py --build` copies `harness/` to `work/i11389-srs-harness` and builds it (release, opt-level 3, overflow checks, ThinLTO, `-C save-temps`; dependencies 16 codegen units, the `evm_rpc` crate 2). The matcher is the one of `RE-002-i11389-spawn-forever-stage-p09` (from `RE-002-i11389-tokio-metrics-spawn`): it extracts all 72 compiled bodies of the harness crate's post-ThinLTO objects and compares every unregistered complete `.text` FDE of a compiled length, with that packet's relocation destination rules. Only the role `stream_next` is registered.

Inference: drop glue is copied into each codegen unit that uses it. The forwarder sits in its own crate (the main trait's instances are elsewhere in the binary and call the other drop shape), and its `StreamDeserializer::next` shares a codegen unit with `MethodResponse::response`, whose vtable takes the drop's address, so LLVM keeps the by-reference drop. In the harness that happens at 2 codegen units for `evm_rpc`.

## Result

| Window | Bytes | Raw-equal | Function | Compiled body |
| --- | ---: | ---: | --- | --- |
| 0x16fd060 | 500 | 468 | `<serde_json::de::StreamDeserializer<StrRead, alloy_primitives::Bytes> as Iterator>::next` | `evm_rpc` harness crate, 2 codegen units |

The whole body is equal outside relocation fields (9 relocation fields, 32 bytes). Destinations: 0x1702c60 (PLT32, Bytes deserialize), 0x1704430 (PLT32, `drop_in_place::<serde_json::Error>`), `StrRead::peek_position` 0x5c56b30, `Error::syntax` 0x5c54800, `slice_index_fail` 0x16817e0 and `panic_in_cleanup` 0x1680cab through the GOT, the jump table 0x47db98 in `.rodata`, a panic location 0x640c0a0 in `.data.rel.ro`, and `_Unwind_Resume`. One new window, 500 B, 468 raw-equal. Two clean builds gave the same `bodies.bin` and `bodies.json` digests. `verify.py` re-derives the comparison, the destinations, three one-byte mutation rejections and the caller set {0x173f540} ([offline.log](offline.log)).

## Controls (negative results kept, `build.py --controls`, raw output in offline.log)

| `evm_rpc` codegen units | `StreamDeserializer<StrRead, Bytes>::next` | Qualifies |
| ---: | ---: | --- |
| 1 | no out-of-line body | no |
| 2 | 500 B | yes |
| 4, 8, 16 | 496 B (error kept in a register, by-value drop copy) | no |

Not in offline.log (scratch builds during the search): the same trait added to the `RE-011-i3922-evm-rpc-server-macro` crate gave 496 B at every count tried (1, 4, 8, 16, 32, 64, 256 for that crate); there `next` shares the `serde_json::de` unit with the main trait's instances.

## Unknowns

- The method's return type. `serde_json::Value` gives `MethodResponse::response::<Value>` at 2496 B (node 0x17019e0: 2501 B, registered by another packet): close, not proven. The placeholder body says nothing about what the forwarder does.
- `ParamsSequence::next_inner::<Bytes>` (0x173f540) stays out of line in the node but is inlined here, and the Bytes deserializer (node 0x1702c60, 1835 B) does not compile to the same length here. This packet registers neither.
- 2 codegen units is what reproduces the body in this one-module crate. It says nothing certain about the settings or size of the node's real `evm_rpc` crate.

## Reproduce

```sh
p=research/work-items/RE-002-i11389-sendraw-stream-p09
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"                   # no rebuild; needs work/index/node-115-fde.tsv (make fde-index)
python3 "$p/build.py" --build --match    # rebuild (rustc 1.95.0, offline registry cache)
python3 "$p/build.py" --controls
```

The captured node binary is read, never executed.
