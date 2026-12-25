# Destructor of a vec::IntoIter over rows with a bounded channel sender

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `dc922184a7`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (448 bytes, 419 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x59d0ad0` | 448 | main | `<alloc::vec::into_iter::IntoIter<sender_rows::Row> as core::ops::drop::Drop>::drop` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

0x59d0ad0 (448 bytes) drops the rest of a `vec::IntoIter` and its buffer. A row has 40 bytes: 24 plain bytes, a Tokio `mpsc::Sender` at +0x18 (its sender count is at +0x1f0 of the shared block, that of a bounded channel) and 8 plain bytes. The release of the sender is inline in the loop; the unwinding path calls the row destructor 0x5947d90.

Observed are the row size, the place of the sender and the callees. The other fields and the message type are stand-ins. Build devices: 16 codegen units, an upstream crate `up` that releases the same channels (so `Arc::drop_slow` is called through a slot), and further rows in `main` that the packet does not compare. The parts behind `#[cfg(..)]` were search options and are off in the registered build. The larger row `Client` models 0x51c3c40, which is not equal yet (347 of 470 bytes) and is not claimed.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 6 referenced symbols: 2 equal body; 1 same length; 1 static or table; 1 different body; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<tokio::sync::mpsc::list::Tx<up::Reply>>::close` | `0x581b8c0` | tokio (1.44.2) _ZN5tokio4sync4mpsc4list11Tx$LT$T$GT$5close17hef944022f442934fE (RE-002-node115-tokio-mpsc-thinlto-link) | same length, 21 fixed bytes differ |
| `alloc::sync::Arc<T,A>::drop_slow` | `0x5a8bd00` | same compiled body as node115-fp-consensus-5a8d420, but 1 of 4 callee/data refer (RE-001-node115-exact-copy-registration) | different body: 328 bytes built, 109 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-sender-rows/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-sender-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
