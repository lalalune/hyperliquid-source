# MessagePack writer of a resting book order, copy with a keyed field writer (0x25db6d0)

- Component: orderbook; dependencies: none. Issues: #3915, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `8e3b69128a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,210 bytes, 1,121 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x25db6d0` | 1,210 | key | `<state_rmp::book::BookOrder<state_rmp::book::PerpMarket> as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde` |

Builds: `key` is `harness/Cargo.toml`, 6 units, flags `['--cfg=n_abs', '--cfg=n_abs2', '--cfg=n_bridge', '--cfg=n_cstk', '--cfg=n_dex', '--cfg=n_fee', '--cfg=n_link', '--cfg=n_locus', '--cfg=n_pbook', '--cfg=n_perp', '--cfg=n_sbook', '--cfg=n_stk', '--cfg=n_tifs', '--cfg=n_ust', '--cfg=n_vault', '--cfg=n_vtg', '--cfg=o_agent', '--cfg=o_bools', '--cfg=o_cls', '--cfg=o_dex', '--cfg=o_fee', '--cfg=o_fusers', '--cfg=o_link', '--cfg=o_locus', '--cfg=o_msc', '--cfg=o_props', '--cfg=o_scales', '--cfg=o_stk', '--cfg=o_ust', '--cfg=o_vtg', '--cfg=tifmod', '--cfg=timebook', '--cfg=w_book', '--cfg=w_positions', '--cfg=w_side', '--cfg=w_tif', '--cfg=w_trackers', '--cfg=n_kind']`.

## What the function does

0x25db6d0 (1,210 bytes) writes one resting order of a book through rmp-serde 1.3.0 in the named form, into the borrowed writer of `to_vec_named`. It is
another copy of 0x449a0b0 (RE-002-node115-state-rmp-book-orders, whose README has the table of keys, offsets and skip conditions): the keys
p n i r O P u t c o and their offsets are the same.

Observed differences from 0x449a0b0:

- `u` (20 bytes at 0xf8) goes through the `Address` newtype writer 0x2277b70; in 0x449a0b0 the hexadecimal text is written in place.
- The writer of `t` (byte at 0x10d) is 0x260f420 and takes its key as an argument (length 1 in ecx); in 0x449a0b0 it has the key inside.

## What decided the match

- The crate is that of RE-002-node115-state-rmp-book-orders with one more record. A writer of a field gets its key as an argument when the same field type
  is written under another key too. The part `n_kind` is such a record (`OrderKind`, key `tif`). It stands in the module of the book order and has the
  field after several others. A first version in the module of the roots with the field in front (both at once; not tested apart) left the function at
  1,198 bytes, as without the record.
- 6 codegen units and a set of optional parts (flags in cases.json): other records of the saved state that use the same writers (`n_*` through `to_vec_named`,
  `o_*` through a serializer that owns its vector), modules with plain statements as weight (`w_*`), and types declared in another module (`tifmod`,
  `timebook`). `hlm search` found the set; it was not reduced, so not every part is known to be needed.

Inferred: all type and field names and the meaning of the fields. The record `OrderKind`, the unit count, weights, module placement and the choice of the
written parts are build devices and not claims about the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 9 equal body; 2 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x260df80` | same compiled body as node115-fp-abci-high-exchange-abstraction-5675cd0, but 3 o (RE-001-node115-exact-copy-registration) | different body: 1219 bytes built, 92 in the node |
| `<alloc::raw_vec::RawVecInner>::finish_grow` | `0x231dc90` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$11finish_gro (RE-002-node115-alloc-vector-link) | different body: 382 bytes built, 233 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-state-rmp-book-order-keyed/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-state-rmp-book-order-keyed/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
