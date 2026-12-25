# RE-002-node115-revm-journal-drop: drop glue of the revm context and journal, and one Debug impl

- Component: foundation; dependencies: rust-core, vendored-crates. Issues: #11389, #3918, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7c525d4c26`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 5 complete functions of the node (2,396 bytes, 2,087 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x29e3690` | 744 | main | `revm-context 41: drop_in_place<JournalInner<JournalEntry>>, copy of the unit at 0x29e3690` |
| `0x29ed9f0` | 302 | main | `revm-context 41: drop_in_place<Context> with a database of size 0, copy of the unit at 0x29ed9f0` |
| `0x2cebd80` | 732 | main | `revm-interpreter 41: <CallInput as Debug>::fmt` |
| `0x4f31150` | 309 | few | `revm-context 41: drop_in_place<Context> with a borrowed database (one pointer)` |
| `0x4f33780` | 309 | few | `revm-context 41: drop_in_place<Context> with a database of size 0, copy of the unit at 0x4f33780` |

Builds: `main` is `harness/Cargo.toml`, 2 units, flags `['--cfg=borrowed', '--cfg=context1', '--cfg=context2', '--cfg=context3', '--cfg=gas', '--cfg=inspect', '--cfg=local1', '--cfg=owned', '--cfg=run1', '--cfg=run2', '--cfg=run3', '--cfg=run4']`; `few` is `harness/Cargo.toml`, 4 units, flags `['--cfg=borrowed', '--cfg=gas', '--cfg=owned', '--cfg=run1', '--cfg=run4']`.

## What the functions are

- `0x29e3690`: drop glue of `revm_context::journal::inner::JournalInner`. The node has four copies of it. The other three (`0x43549d0`, `0x4f2e5c0`, `0x5626800`) are in RE-001-node115-bytes-1111.
- `0x29ed9f0` and `0x4f33780`: drop glue of `revm_context::Context` with a database of size 0. They are two copies in two code units. They differ in the capacity tests of the inlined `LocalContext` glue: `neg`/`jo`/`jae` at `0x29ed9f0`, two separate tests at `0x4f33780`.
- `0x4f31150`: the same glue with a borrowed database, so the fields behind the database are 8 bytes later.
- `0x2cebd80`: the derived `Debug::fmt` of `revm_interpreter::CallInput`.

`EmptyDB` is a stand-in. The code shows only the size of the database and that it has no drop glue.

## What decides the bytes

- **bytes 1.11.1.** The glue of a `Bytes` value passes a pointer to the data word to the vtable entry (`lea rdi`). Version 1.12 passes the word by value.
- **revm features.** `CfgEnv` has the size the node uses with `optional_balance_check`, `optional_block_gas_limit` and `optional_no_base_fee`, as found in RE-002-revm-context-features.
- **`revm-context-interface` as one codegen unit.** `Arc::<[u64; 256]>::drop_slow` is `#[inline(never)]`, and its only copy (`0x5be3ec0`) is in the unit that also holds the gas functions. When a caller of it from that crate is in the same unit, the function is known not to unwind there. The glue in the node units above has no landing pad at the call to `drop_slow`, and `calculate_initial_tx_gas` (`0x5be3cd0`, registered elsewhere) has none either. With the default 16 units, each has one extra pad and an extra call to `panic_in_cleanup`. That the node was built with one unit for this crate is not claimed; the split of the crate into units only has to keep the two functions together.

## Harness

`src/main.rs` builds and drops contexts and evms of published crates. Build devices:

- Parts of the harness are behind `#[cfg(NAME)]`, and the two builds turn on different parts. Each part is one more user of the glue. The number of users decides whether a small wrapper glue is kept or inlined into its callers.
- The build `main` has two codegen units and the build `few` has four.
- The profile override `codegen-units = 1` for `revm-context-interface`.
- `#[inline(never)]` on the harness functions.

Glue is copied into every unit, so a call to the glue of `TxEnv`, `JournalInner` or `LocalContext` goes to another address in each region of the node. These bindings are therefore given per case. All of these addresses have their own windows.

## Open

`0x563a360` (454 bytes) is the glue of the whole `Evm` with a borrowed database. The best build differs in 24 of 107 instructions. The first difference is the same capacity test: the node has the separate form of `0x4f33780`, the harness the merged form of `0x29ed9f0`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 21 referenced symbols: 16 equal body; 3 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<revm_context::journal::inner::JournalInner<revm_context_interfa` | `0x4f2e5c0` | core::ptr::drop_in_place<revm_context::journal::inner::JournalInner<revm_context (RE-001-node115-bytes-1111) | different body: 613 bytes built, 744 in the node |
| `<hashbrown::raw::RawTable<(alloy_primitives::bits::address::Address, std::collections::has` | `0x2a03a10` | hashbrown (0.12.3,0.14.5) _ZN79_$LT$hashbrown..raw..RawTable$LT$T$C$A$GT$$u20$as (RE-002-node115-hashbrown-seed-link) | different body: 260 bytes built, 255 in the node |
| `const_hex::encode_inner` | `0x14500d0` | const-hex 1.14.0 encode_inner 387-byte variant (RE-002-node115-tokio-alloy-trie-display) | different body: 171 bytes built, 387 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-revm-journal-drop/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-revm-journal-drop/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
