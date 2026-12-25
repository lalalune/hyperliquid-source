# RE-009: drop glue of the archive block reader's task output

- Component: foundation; dependencies: rust-core. Issues: #3910, #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `18c3f14a0f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (904 bytes, 812 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2ded1b0` | 904 | main-u8 | `core::ptr::drop_in_place::<core::task::poll::Poll<core::result::Result<core::result::Result<archive_poll_drop::row::BlockAndReceipts, archive_poll_dro` |

Builds: `main-u8` is `harness/Cargo.toml`, 8 units.

`0x2ded1b0` (904 bytes) is the destructor of `Poll<Result<Result<archive row, reader error>, JoinError>>`: the output slot of the blocking task that the block reader (`db/src/block_reader.rs`) starts. Its only callers are the two drop sites of the task's `JoinHandle::poll` at `0x2e4b3d0`, matched in [RE-009-i3912-block-read-join-poll](../RE-009-i3912-block-read-join-poll/README.md), which left this drop open. [RE-009-node115-i3910-step2-a](../RE-009-node115-i3910-step2-a/README.md) matched the drop of the inner `Result` (`0x2a978d0`, 792 bytes); the code after the first two tag tests is the same.

Observed, by the first word:

* 4 (pending): nothing.
* 3 (join error): the word at `+0x10` is a boxed panic payload or null, `+0x18` its vtable. The payload is dropped through the vtable and freed with jemalloc's `sdallocx`, with an alignment flag when the alignment is above 16 or above the size.
* 2 (reader error): the tag at `+8`. 0 and 1 own nothing, 2 calls the first function of the table that its pointer at `+0x10` refers to (`anyhow::Error`), 3 and 4 free a string (`+0x10` capacity, `+0x18` pointer).
* anything else is a row: the header's `Bytes` at `+0x40` is dropped through its vtable (`+0x20`), then the block body at `+0x330`, the receipts at `+0x378` (40 bytes each), the system transactions at `+0x390` (288 bytes each) and the map at `+0x3a8`. The map is a `BTreeMap` when its first word is `i64::MIN`, otherwise a ring of 56-byte pairs that is dropped as two slices.

The harness has the row model of the earlier archive packets (`src/evm.rs`, `src/row.rs`; origin named in the files) with the published `bytes` 1.11.1, `anyhow` 1.0.86, `once_cell` 1.21.4 and Tokio 1.53.1, and takes a function pointer to `JoinHandle::<Out>::poll`.

Build devices: 8 units, and `users()` with eleven further users of the row's destructors. Without them LLVM inlines the receipt drop and the drop of the whole system-transaction vector (824 bytes instead of 904). Both were found by search and say nothing about the node's own calls.

Inferred: type and field names, and that the reader error has two string variants (the code only shows tags 3 and 4 with the same layout).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 8 equal body; 1 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<archive_poll_drop::evm::BlockBody>` | `0x2de7700` | same compiled body as node115-rust-core-storage-archive-value-ownership-4231a30, (RE-001-node115-exact-copy-registration) | different body: 451 bytes built, 429 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-archive-poll-drop/harness/Cargo.toml
python3 -B research/work-items/RE-009-node115-archive-poll-drop/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
