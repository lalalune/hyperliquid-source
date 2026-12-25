# Halt of one perpetual market (0x2bee760)

- Component: dex-registry; dependencies: none. Issues: #3920, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e5f448285f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,390 bytes, 1,179 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2bee760` | 1,390 | main-u4 | `node115_halt_market::halt_market` |

Builds: `main-u4` is `harness/Cargo.toml`, 4 units.

## What the function does

`0x2bee760` (1,390 bytes) takes the state (short layout, clearinghouses at `+0x7c0`) and a perpetual asset number, and returns nothing. It is the third copy of the function that RE-006-node115-orderbook-perp-halt-match compares at `0x54ca190` and `0x54c9c70`. Callers: `0x28cd7a0`, `0x2913750` and the time gate `0x2bf2c70`.

1. The clearinghouse row of DEX `asset / 10000` (stride `0x510`) is looked up; a missing one is error tag `0x156` and a panic (`clearinghouses.rs:17:33`). If the ordered set at `+0x4c8` holds the asset already, the build mode (`0x64f01c0`) is read and the function returns.
2. The asset goes into the set. Here the search of the set is inlined and only `VacantEntry::insert_entry` (`0x26dbd40`) is called; the two known copies call the whole insertion.
3. The book row of the DEX (stride `0x200`, state `+0x3ac0`, `perp_dex.rs:34:33`) and book `asset % 10000` (stride `0x120`, `books.rs:19:47`) are looked up. `0x23e8000` gets the book and `0x2d31e50` the object at `+0x188` of the row; both write into one list of 0x2b8-byte records, which goes to `0x2419810` with the DEX number.
4. The clearinghouse row is looked up again. `0x4473440` returns a list of 0x278-byte records for the asset. The transaction hash comes from `0x421dc00` (chain byte `+0xb9a`, height `+0x28`, action counter `+0`, sub-index 0), or 32 zero bytes without a counter. `0x276d4d0` gets row, list, hash with tag 1, a null pointer, the constant `0x30003` and a new record list, which goes to `0x2419810` too.
5. The build mode is read again (its value is not used).

That the set means "halted" and that step 4 settles positions is inferred from the order of the calls.

## What the code shows about the source (inference)

* The error of the book-row lookup is dropped with another copy of the drop function (`0x42320d0`) than the errors of the clearinghouse lookups (`0x44e0810`). The harness gets this by having the book-row lookup in another crate (`harness/rows`).
* The chain byte is an argument of the hash helper and is read before the counter is tested. Read inside the test, the code is the same but the exception table is not (seen before in RE-010-node115-exchange-end-block-action).
* Dropping a 0x278-byte record cannot unwind: the list's drop loop has no cleanup path, unlike in `0x54ca190`.

## Harness and build devices

* Callees, records and the state are stand-ins with the observed offsets, sizes and signatures; their bodies are not modelled. The two GOT calls go to exported functions of `harness/base`.
* `discard`, `discard_one` and `rows::discard` are extra users of drop functions. `Weight for VacantEntry<Mark, Mark>` (4,096 `black_box` statements) keeps the unit of `btree::map::entry` apart, so that `insert_entry` stays a call while the drop functions share the unit of the function. 4 units; at 3, 5, 6 and 7 units the code differs. These are build devices, not claims about the node.
* The static `BUILD_MODE` is private, so its six references are relative to its section: four of them are at `+0x18` (the state word of the `LazyLock`, node `0x64f01d8`), two at `+0` (node `0x64f01c0`). Both belong to one object in the build and in the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 20 referenced symbols: 10 different body; 6 equal body; 3 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<rows::Event>>` | `0x2c86c40` | core (rustc 1.95.0) drop_in_place::<Vec<T>>, element size 0x2b8, align 8, out-of (RE-001-i3906-foundation-relocations-wave3) | different body: 208 bytes built, 194 in the node |
| `core::ptr::drop_in_place::<rows::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-i3912-action-wire-relocations-wave2) | different body: 374 bytes built, 842 in the node |
| `core::ptr::drop_in_place::<node115_halt_market::Position>` | `0x23007c0` | 632-byte record element drop with two 288-byte halves (RE-010-i3919-exchange-record-pair) | different body: 200 bytes built, 175 in the node |
| `node115_halt_market::callee::cancel_book` | `0x23e8000` | nothing | different body: 67 bytes built, 1094 in the node |
| `node115_halt_market::callee::cancel_triggers` | `0x2d31e50` | TWAP market sweep, user looked up in place (RE-001-i3906-foundation-dec24-wave3) | different body: 65 bytes built, 1608 in the node |
| `node115_halt_market::callee::flush` | `0x2419810` | nothing | different body: 283 bytes built, 2992 in the node |
| `node115_halt_market::callee::settle` | `0x276d4d0` | nothing | different body: 94 bytes built, 2857 in the node |
| `node115_halt_market::callee::tx_hash` | `0x421dc00` | L1 transaction hash from chain, height, index and sub-index: ABI or MessagePack  (RE-010-i3914-l1-shared-relocations-wave3) | different body: 87 bytes built, 1393 in the node |
| `core::ptr::drop_in_place<rows::L1Err>` | `0x42320d0` | core::ptr::drop_in_place of the shared Error with address-taking I/O drop, calle (RE-001-i3906-foundation-relocations-wave5) | different body: 374 bytes built, 842 in the node |
| `ob_dex_positions_m` | `0x4473440` | nothing | different body: 67 bytes built, 2247 in the node |

Panic locations in first-party files: the node names `l1/src/books.rs:19:47`, `l1/src/dex_registry/clearinghouses.rs:17:33`, `l1/src/dex_registry/perp_dex.rs:34:33`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-halt-market/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-halt-market/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
