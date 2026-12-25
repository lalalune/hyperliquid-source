# FixedBytes<32> readers over the MessagePack extension reader

- Component: foundation; dependencies: vendored-crates. Issues: #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `709140868f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (667 bytes, 621 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x26964e0` | 313 | main | `alloy-primitives FixedBytes<32> visit_seq over rmp-serde ExtDeserializer` |
| `0x3d41050` | 354 | more | `alloy-primitives FixedBytes<32> deserialize from rmp-serde ExtDeserializer, visit_seq inlined` |

Builds: `main` is `harness/Cargo.toml`, 3 units; `more` is `harness/Cargo.toml`, 3 units, flags `['--cfg=more']`.

Observed: both functions fill 32 bytes from the extension reader of rmp-serde, one element at a time. The reader is 16 bytes long; its state is at +0xc, and state 2 is the end. An early end gives `invalid length` with the count so far. After the last byte one more element is read: if there is one, the error has the length 33 (0x21); an error of that read is dropped and ignored, which is what `if let Ok(Some(_))` in alloy-primitives does.
- 0x26964e0 is called by 0x17f7c60, the reader of the newtype `EvmTxHash` (RE-008-node115-p02-evm-tx-hash). It works on the caller's reader in place.
- 0x3d41050 is called by 0x2f71f60, the second copy of that reader (RE-001-node115-evm-broadcaster). It first copies the reader to its own frame, and it lies among the `deserialize` functions of `FixedBytes`, before the JSON readers from 0x3d411c0 on. So the harness function is `deserialize` with `visit_seq` inlined.
The third copy, 0x4e2f7a0 (419 bytes, RE-005-ext-reader-4e2f7a0), is not equal to either: it keeps a landing pad for the dropped element.
Harness: the published crates alloy-primitives 1.6.1 and rmp-serde 1.3.0 (the source of this reader is the same in alloy-primitives 1.4.1 to 1.7.3), and the enum of RE-008-node115-p02-evm-tx-hash.
What decided the match: (1) in the node the drop of `Result<Option<u8>, Error>` is inlined on the cleanup path too, where it does nothing, so the landing pad disappears. That needs a second user of the drop of the rmp-serde error in the codegen unit of the visitor. (2) in 0x3d41050 the drop of `io::Error` takes a pointer. LLVM passes the content instead when it sees every use of that function; it keeps the pointer when the address of the function is taken in the same unit.
Build devices: 3 codegen units; an untagged enum `Either` that reads the same type; a trait method for `FixedBytes<32>` that takes the address of the `io::Error` drop (rustc puts a method into the unit of its self type); and for 0x3d41050 six more readers behind `--cfg=more`. A search over optional code found them. They say nothing about the calls or units of the node.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the callers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 5 equal body; 1 different body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<std::io::error::Error>` | `0x26ae520` | core (rustc-1.95.0-sysroot) _ZN4core3ptr42drop_in_place$LT$std..io..error..Error (RE-002-node115-wave20-alloc-drop-link) | different body: 170 bytes built, 206 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-alloy-fixed-bytes-ext-seq/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-alloy-fixed-bytes-ext-seq/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
