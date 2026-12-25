# node #115: vectors collected from ring rows that own memory

- Component: foundation; dependencies: rust-alloc. Issues: #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b13ad67ce2`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 8 complete functions of the node (9,591 bytes, 9,318 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2363060` | 1,156 | map-u32_vu64-rows-keys-u2 | `alloc Vec<row>::from_iter(vec_deque::IntoIter<row>), 32-byte rows, small key and a Vec of words` |
| `0x23634f0` | 1,156 | map-u32_vu64-rows-keys-u2 | `alloc Vec<row>::from_iter(vec_deque::IntoIter<row>), 32-byte rows, small key and a Vec of words` |
| `0x2368aa0` | 1,333 | map-a20_vu64-rows-keys-u2 | `alloc Vec<row>::from_iter(vec_deque::IntoIter<row>), 48-byte rows, 20-byte key and a Vec of words` |
| `0x2378da0` | 1,329 | map-str_a20-rows-vals-u2 | `alloc Vec<row>::from_iter(vec_deque::IntoIter<row>), 48-byte rows, string key and 20 bytes` |
| `0x2382300` | 1,313 | map-a20_str-rows-keys-u2 | `alloc Vec<row>::from_iter(vec_deque::IntoIter<row>), 48-byte rows, 20-byte key and a string` |
| `0x3da8960` | 652 | map-a20_u16-rows-keys-u2 | `alloc Vec<row>::from_iter(vec_deque::IntoIter<row>), 22-byte rows of alignment 1` |
| `0x3db5ac0` | 1,115 | map-u64_l96v-other-rows-diter-back-u4 | `<alloc::vec::Vec<(u64, map::P<0, map::l1_map::L1Map<[u8; 20], (alloc::vec::Vec<u64>,` |
| `0x3dc4c20` | 1,537 | map-v24_128-rows-vals-caps-u2 | `<alloc::vec::Vec<([u8; 20], map::P<2, alloc::vec::Vec<[u64; 3]>, 8>)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<([u8; 20], map::P<2, al` |

Builds: `map-u32_vu64-rows-keys-u2` is `harness/Cargo.toml`, target `map`, 2 units, flags `['--cfg', 'row="u32_vu64"', '--cfg', 'rows', '--cfg', 'keys']`; `map-str_a20-rows-vals-u2` is `harness/Cargo.toml`, target `map`, 2 units, flags `['--cfg', 'row="str_a20"', '--cfg', 'rows', '--cfg', 'vals']`; `map-a20_str-rows-keys-u2` is `harness/Cargo.toml`, target `map`, 2 units, flags `['--cfg', 'row="a20_str"', '--cfg', 'rows', '--cfg', 'keys']`; `map-a20_vu64-rows-keys-u2` is `harness/Cargo.toml`, target `map`, 2 units, flags `['--cfg', 'row="a20_vu64"', '--cfg', 'rows', '--cfg', 'keys']`; `map-a20_u16-rows-keys-u2` is `harness/Cargo.toml`, target `map`, 2 units, flags `['--cfg', 'row="a20_u16"', '--cfg', 'rows', '--cfg', 'keys']`; `map-v24_128-rows-vals-caps-u2` is `harness/Cargo.toml`, target `map`, 2 units, flags `['--cfg', 'row="v24_128"', '--cfg', 'rows', '--cfg', 'vals', '--cfg', 'caps']`; `map-u64_l96v-other-rows-diter-back-u4` is `harness/Cargo.toml`, target `map`, 4 units, flags `['--cfg', 'row="u64_l96v"', '--cfg', 'other', '--cfg', 'rows', '--cfg', 'diter', '--cfg', 'back']`.

These eight functions are `Vec::from_iter` bodies of the Rust library over the owning iterator of a `VecDeque`. Each is called only from
registered `BTreeMap::from_iter` bodies, which the first-party ring-or-tree map reaches when a ring becomes a tree.

What the node code shows (row size, position of the owned part):

- `0x2368aa0`: 48 bytes, a `Vec` of words at +0x18 behind 20 key bytes. `0x2378da0`: 48 bytes, a string at +0 and 20 bytes behind it.
  `0x2382300`: 48 bytes, 20 key bytes and a string at +0x18. The three bodies free the rows that are left with one `sdallocx` per row.
- `0x2363060` and `0x23634f0`: 32 bytes, a `Vec` of words at +8. Both have the same bytes.
- `0x3dc4c20`: 128 bytes, a `Vec` of 24-byte elements at +0x28.
- `0x3da8960`: 22 bytes, alignment 1, nothing owned.
- `0x3db5ac0`: 80 bytes. The rows that are left are dropped by a call to `0x45363d0`, the drop of a slice of 80-byte rows. That callee shows a
  ring-or-tree map at +0x18 of the row. The harness row has its map at +8: only the row size is visible in the compared body.

Build devices: one row type per build (`--cfg row="..."`) and switches for more users of the same library code. With a single collector
LLVM keeps the counter of the ring iterator (`inc` before the copy) and moves the block that drops the remaining rows; a second collector over
the same iterator (`keys` or `vals`: only the keys or only the values) at 2 units gives the node's code, which keeps the length counter
(`inc` after the copy). `caps` (vectors of four alignments), `other` (vectors of other elements), `diter` (one more drop of the iterator) and
`back` (tree to ring) keep the shared helpers of `Vec` and the drops out of line. The set of switches was found by search and says nothing
about the node's own calls. In the six bodies compiled as `map::rows::rows` the collector is inlined into its only caller, which has the same
arguments; the comparison covers the collector's code, not the name.

`harness/src/l1_map.rs` is the repository's own `src/node115-base/src/l1_map.rs` without its tests; only its type is used here.
Still open in this family: `0x23490c0` and `0x235b860` (80-byte rows whose last landing pad drops the ring inline).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 9 referenced symbols: 4 equal body; 2 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(u64, map::P<0, map::l1_map::L1Map<[u8; 20], (a` | `0x3d81bc0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr84drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-hashbrown-wave20-glue-link) | different body: 1510 bytes built, 94 in the node |
| `core::ptr::drop_in_place::<[(u64, map::P<0, map::l1_map::L1Map<[u8; 20], (alloc::vec::Vec<` | `0x45363d0` | Ring and tree slice cleanup: 80-byte records via (RE-001-i3929-ring-tree-slices) | different body: 1622 bytes built, 308 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-ring-owned-row-collectors/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-ring-owned-row-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
