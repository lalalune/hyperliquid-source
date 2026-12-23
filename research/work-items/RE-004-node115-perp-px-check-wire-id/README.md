# RE-004-node115-perp-px-check-wire-id: the perp price check that logs an invalid price

- Component: assets; dependencies: none. Issues: #3925, #3908, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b6c207a258`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (571 bytes, 510 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x366c160` | 571 | main | `perp price check that logs "Invalid {external perp|oracle} price asset={} error={}" and returns no price` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

## What the function does

Read from the node code; names are inferred. Arguments: internal asset index, raw price, a context pointer, a `Vec<String>` and a kind byte.

- It calls the price lookup `0x3be28a0`. For `Ok` (u16 tag 0x1a2) it returns the price.
- Otherwise it formats `Invalid {} price asset={} error={}` with `external perp` for kind 2 and `oracle` for the other kinds, the wire id of the asset, and the error text from `0x46de430`. The text is pushed to the vector, the error is dropped (`0x36dae30`), and no price is returned.

## What was open and how it closed

[RE-001-i3925-p01-perp-px-check](../RE-001-i3925-p01-perp-px-check/README.md) had this function at full length with two different bytes: `cmp r14, 0x2710; jae` instead of the node's `cmp r14, 0x270f; ja` in the inlined conversion of the asset index to its wire id. The harness here is the one of that packet with one change: the conversion moves the +100000 case into a `#[cold]` function, the form that also closed [RE-007-node115-hip3-order-check-wire-id](../RE-007-node115-hip3-order-check-wire-id/README.md).

Build devices: the conversion is in a crate of its own, `#[inline(never)]` on the price lookup, the error text and the check itself, `black_box` users in `main`, jemalloc as the global allocator, and a 418-variant stand-in for the error enum with invented variant names. They reproduce the code layout and are not claims about the original source.

The component is that of the earlier row for this extent (two of its three callers have the lead assets).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 5 equal body; 4 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<pxh::L1Err>` | `0x36dae30` | drop_in_place of the 418-variant signer recovery error (RE-005-node115-error-drop-glue) | different body: 245 bytes built, 842 in the node |
| `pxh::perp_px` | `0x3be28a0` | parse::perp_px (RE-004 i3908-b5 reconstruction; lead l1/src/perp_meta.rs) (RE-004-i3908-b5-prices-at-precision) | different body: 110 bytes built, 423 in the node |
| `pxh::describe` | `0x46de430` | Action error reply converter (RE-010-i3912-action-reply-converters) | different body: 79 bytes built, 586 in the node |
| `<u32 as core::fmt::Display>::fmt` | `0x46f3b70` | core::fmt 20-byte field display [FDE twin of; relocation destinations unverified (RE-001-i3906-foundation-relocations-wave3) | different body: 251 bytes built, 51 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-perp-px-check-wire-id/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-perp-px-check-wire-id/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
