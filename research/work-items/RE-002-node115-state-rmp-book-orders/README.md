# MessagePack writers of a resting book order (0x4499aa0, 0x449a0b0)

- Component: orderbook; dependencies: none. Issues: #3915, #3907.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2cffa5839c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,648 bytes, 2,432 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4499aa0` | 1,537 | book | `<state_rmp::book::BookOrder<state_rmp::book::PerpMarket> as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<alloc::vec::Ve` |
| `0x449a0b0` | 1,111 | book | `<state_rmp::book::BookOrder<state_rmp::book::PerpMarket> as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode::Serializer<&mut rmp_serde` |

Builds: `book` is `harness/Cargo.toml`, 6 units, flags `['--cfg=n_abs', '--cfg=n_abs2', '--cfg=n_bridge', '--cfg=n_cstk', '--cfg=n_dex', '--cfg=n_msc', '--cfg=n_ptwap', '--cfg=n_sbook', '--cfg=n_stk', '--cfg=n_ust', '--cfg=n_vault', '--cfg=n_vtg', '--cfg=o_bridge', '--cfg=o_locus', '--cfg=o_perp', '--cfg=o_props', '--cfg=o_ptwap', '--cfg=o_spot', '--cfg=ootbook', '--cfg=sidemod', '--cfg=volmod', '--cfg=w_book', '--cfg=w_side', '--cfg=w_trackers']`.

## What the functions do

Both functions write one resting order of a book through rmp-serde 1.3.0 in the named form. 0x4499aa0 (1,537 bytes) writes into a serializer that owns
its `Vec<u8>` (rmp-serde buffers the elements of a sequence of unknown length that way), 0x449a0b0 (1,111 bytes) into the borrowed writer of
`to_vec_named`. The callers of 0x4499aa0 are the two slot writers 0x4218d70 and 0x42190e0.

Observed: keys, their order, the offsets, and which keys can be left out.

| Key | Offset | Written |
| --- | --- | --- |
| p | tag 0, value 8 | only when the tag is set |
| n | tag 0x10, value 0x18 | only when the tag is set |
| i | byte 0x10c | only when true |
| r | u64 0xe0 | only when not zero |
| O | u64 0xe8 | only when not zero |
| P | tag 0xd8, u32 0xdc | only when the tag is set (0x44fc950) |
| u | 20 bytes at 0xf8 | always, as hexadecimal text (impl-serde 0x2eabb50, then `write_str`) |
| t | byte 0x10d | always, empty as null (0x44f83e0) |
| c | record at 0x20 | always (0x44fa140, which calls 0x449a870) |
| o | u64 0xf0 | always (0x44f69e0) |

The offsets in the table are those of 0x4499aa0. The functions that write `P`, `t`, `c` and `o` have the key inside.

## What the node code showed about the types

The type library is that of RE-002-node115-state-tree-writers as corrected in RE-002-node115-state-rmp-records. Two fields of the book order were wrong
there; the length of the map, which the function computes first, shows both:

- `P` is an optional u32: the length adds the 32-bit word at 0xd8 itself, a tag of 0 or 1, not a test of the value for zero.
- `t` is always counted (the constant is 4: `u`, `t`, `c`, `o`), so it has no skip condition.

In the order record at 0x20 (writer 0x449a870, not compared here) the size `S` is an optional value too: tag at 0, value at 8.

## What decided the match

- 6 codegen units and the listed optional parts: other records of the saved state that use the same writers (`n_*` through `to_vec_named`, `o_*` through the
  owned serializer), three modules with plain statements as weight (`w_book`, `w_side`, `w_trackers`), and three types declared in modules of their own
  or of the user records (`sidemod`, `volmod`, `ootbook`). `hlm search` found the set; it was not reduced, so not every part is known to be needed.
  5 units give the same two bodies.
- With `is_default` in the record's codegen unit the marker of `i` is folded to 0xc3; in the node it is a call of `Marker::to_u8` (0x3d52310) with the
  constant 0xc3, so the test was inlined later than that call was fixed.
- The two market kinds give one body; the node has two callers, one for each slot writer. Which market each serves is not shown by the bytes.

Inferred: all type and field names and the meaning of the fields. Unit count, weights, module placement and the choice of the written parts are build
devices and not claims about the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 12 equal body; 7 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::str::write_str::<alloc::vec::Vec<u8>>` | `0x41c6610` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h21a3aa8f05e6cd09E (RE-002-node115-rmp-encode-link) | different body: 650 bytes built, 532 in the node |
| `rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>` | `0x41c6110` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h20278b576b88f0fbE (RE-002-node115-rmp-encode-link) | different body: 1184 bytes built, 1270 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x3d517e0` | rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter> (RE-002-node115-thinlto-std-vendor-census-units) | different body: 405 bytes built, 626 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x43bd910` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `<rmp_serde::encode::Compound<alloc::vec::Vec<u8>, rmp_serde::config::DefaultConfig> as ser` | `0x44fa140` | MessagePack key wrapper: c (RE-001-i3929-short-field-pair) | different body: 1421 bytes built, 167 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x44f8b80` | same compiled body as node115-fp-abci-high-exchange-abstraction-5675cd0, but 3 o (RE-001-node115-exact-copy-registration) | different body: 1273 bytes built, 92 in the node |
| `<alloc::raw_vec::RawVecInner>::finish_grow` | `0x43bd550` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$11finish_gro (RE-002-node115-wave20-alloc-drop-link) | different body: 382 bytes built, 233 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-state-rmp-book-orders/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-state-rmp-book-orders/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
