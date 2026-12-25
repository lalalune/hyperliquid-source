# Ring-to-vector collectors for 136-byte and 120-byte map rows

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c40be66039`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,324 bytes, 2,208 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x237e3b0` | 1,295 | main | `<alloc::vec::Vec<(deque_collect_rows::UserNonce, deque_collect_rows::Tail<deque_collect_rows::Map<u64, u64>, 7>)> as alloc::vec::spec_from_iter::SpecF` |
| `0x2381ef0` | 1,029 | main | `<alloc::vec::Vec<(alloc::string::String, deque_collect_rows::Tail<alloc::string::String, 11>)> as alloc::vec::spec_from_iter::SpecFromIter<(alloc::str` |

Builds: `main` is `harness/Cargo.toml`, 4 units, flags `['--cfg=d3', '--cfg=d5', '--cfg=d6']`.

Both functions are `Vec<(K, V)>::from_iter` over a `vec_deque::IntoIter`: the first step of turning the ring form of the node's ordered map into a tree
(`BTreeMap::from_iter` collects the rows into a vector, sorts it and builds the tree). Each has one caller, a `BTreeMap::from_iter`.

| Function | Row | Caller | Row in the harness |
| --- | ---: | --- | --- |
| `0x2381ef0` | 136 bytes | `0x23b4e80` | `String` key, value of 112 bytes that owns one buffer |
| `0x237e3b0` | 120 bytes | `0x23b39d0` | 32-byte key without drop glue, value of a map (32 bytes) and 56 plain bytes |

The registered relatives `0x2351290` (136 bytes) and `0x235d330` (120 bytes) have the same instructions up to the cleanup code. The cleanup differs with the
drop glue of the row: `0x2381ef0` has one call of `panic_in_cleanup`, `0x237e3b0` has three. Of the tried rows only those in the table give the node's
cleanup: for 136 bytes a value with a string, not one with a map; for 120 bytes a value with a map, not two strings.

Observed: row sizes, the calls, the two drop functions of each cleanup, and the order of the blocks. Inferred: the names; the plain bytes of a row could be
any fields without drop glue.

Build devices: four codegen units; `insert`, a second user of the promotion for each row type; `other_tree` and `other_words`, two other vector collects. With
them the branch for a failed allocation stays next to its test as in the node. They say nothing about the node's own code.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 10 referenced symbols: 4 different body; 2 equal body; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(deque_collect_rows::UserNonce, deque_collect_r` | `0x2303cb0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr87drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-001-i3906-foundation-relocations-wave5) | different body: 219 bytes built, 86 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(alloc::string::String, deque_collect_rows::Tai` | `0x23009a0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-imports-link) | different body: 150 bytes built, 270 in the node |
| `<alloc::collections::vec_deque::VecDeque<(deque_collect_rows::UserNonce, deque_collect_row` | `0x24fb270` | alloc (rustc-1.95.0-sysroot) VecDeque::drop for a row layout read from the node  (RE-002-node115-alloc-p03-unit-splits) | different body: 402 bytes built, 278 in the node |
| `<alloc::collections::vec_deque::VecDeque<(alloc::string::String, deque_collect_rows::Tail<` | `0x24ff480` | exact copy of node115-info-api-i3921-reply-2ee1800; every callee and data refere (RE-001-node115-exact-copy-registration) | different body: 278 bytes built, 478 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-deque-collect-rows/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-deque-collect-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
