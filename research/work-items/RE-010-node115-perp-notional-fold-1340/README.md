# RE-010-node115-perp-notional-fold-1340: perp order notional step for the second exchange state

- Component: exchange; dependencies: rust-core. Issues: #3919, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `80579d9dc7`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (455 bytes, 408 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x54413e0` | 455 | main | `Map::try_fold step of the perp order notional collection, exchange state with the clearinghouses at +0x1330` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the function does

It is one `Map::try_fold` step of collecting order notionals from a slice of 72-byte requests into `Result<Vec<(asset, notional)>, _>`. The code equals `0x294c250` and `0x543f7c0` of [RE-010-node115-perp-notional-fold](../RE-010-node115-perp-notional-fold/README.md) except for the offset of the clearinghouse vector length in the exchange state: `+0x1340` here, `+0x7d0` there. That packet describes the steps: kind check, clearinghouse lookup, book lookup, best bid and ask, midpoint, checked product, and the errors 0x62, 0x156, 0x196 and 0x6d.

Its caller `0x5b8b260` calls it twice. The registry has that caller as a copy of `0x5b8b400` with other callees.

## Harness

The source is the one of that packet with the state layout as a const parameter and these changes:

- The error type and the clearinghouse lookup are in the crate `l1`, the closure is in the crate `exchange`. The node calls two copies of the error drop glue here (`0x44e0810` from the lookup and its panic path, `0x5630000` from the closure), and two crates give two copies in the same places. The two bindings of `drop_in_place<L1Err>` are therefore pinned to the symbol hash of each copy.
- The conversion of the asset index to its wire id is in the crate `asset`, with the +100000 case in a `#[cold]` function.
- `#[inline(never)]` on the collection, on the stand-in for the book lookup and on the stand-in for the best prices. Only the call boundary of the two stand-ins is modelled.

The crate boundaries are build devices. The node may have a module boundary in these places.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 4 different body; 2 equal body; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place<l1::err::L1Err>` | `0x44e0810` | Action wire error_drop error drop copy (c44e0810 copy) at (RE-010-node115-error-drop-copies) | different body: 962 bytes built, 842 in the node |
| `core::ptr::drop_in_place<l1::err::L1Err>` | `0x5630000` | exact copy of node115-i3925-error-drop-42320d0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 962 bytes built, 842 in the node |
| `exchange::book` | `0x5b03a10` | dex-registry dex_ex_perp4630_book_idx_198 (RE-007-node115-dex-registry-logic-byt (RE-007-i3920-dex-registry-upper-books) | different body: 75 bytes built, 198 in the node |
| `exchange::sides` | `0x50eaf10` | l1/book best price of both sides, iterator stepped in place (RE-006-best-price-22f6370) | different body: 10 bytes built, 650 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-perp-notional-fold-1340/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-perp-notional-fold-1340/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
