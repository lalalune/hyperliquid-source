# Ordered sets of 20-byte keys rebuilt from other sets (0x22bd170, 0x22b9bf0, 0x22c0f80)

- Component: foundation; dependencies: rust-alloc. Issues: #3906 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2ab9f17a3e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,011 bytes, 2,792 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x22b9bf0` | 993 | mapped | `<alloc::collections::btree::set::BTreeSet<node115_address_keys::Address> as core::iter::traits::collect::FromIterator<node115_address_keys::Address>>:` |
| `0x22bd170` | 993 | mapped | `<alloc::collections::btree::set::BTreeSet<node115_address_keys::Address> as core::iter::traits::collect::FromIterator<node115_address_keys::Address>>:` |
| `0x22c0f80` | 1,025 | tagged | `<alloc::collections::btree::set::BTreeSet<node115_address_keys::Address> as core::iter::traits::collect::FromIterator<node115_address_keys::Address>>:` |

Builds: `mapped` is `harness/Cargo.toml`, 4 units, flags `['--cfg', 'mapped']`; `tagged` is `harness/Cargo.toml`, 4 units, flags `['--cfg', 'tagged']`.

Three copies of `BTreeSet::<[u8; 20]>::from_iter` over the owning iterator of another tree (993, 993 and 1,025 bytes): collect into a vector, sort it (insertion sort up to 20 keys, else
`driftsort_main`), then build a tree from the sorted rows with `bulk_push`. Direct callers: 0x22bd170: 0x2af0660 (at 0x2af12dd), 0x2cbbbe0 (at 0x2cbc9b2); 0x22b9bf0: none found; 0x22c0f80: none found.

Observed: rows of 20 bytes with alignment 1; the source leaf has the keys at +8 with stride 0x14 (0x22bd170, 0x22b9bf0) or at the start with stride 0x30 (0x22c0f80). In the last one the first word of the
key is compared with 2, the value that marks a missing item, and the address is read at +0x18. The two 993-byte copies differ only in the copies of `bulk_push` (0x1cdcdb0, 0x1cf4750) and `driftsort_main`
(0x4f3cef0, 0x36f6870) that they call. The key names, the closures and the other fields of the 48-byte key are examples with the same layout.

What decided the match:
- The allocation-failure branch stands in line when `RawVecInner::try_allocate_in` is private to the unit of `from_iter`, its only caller is `RawVecInner::with_capacity_in`, and that function is used with several
  alignments in the unit. LLVM then inlines the former into the latter while the alignment is still an argument.
- The vector's length is stored before the source iterator is drained when `Map::fold` with its closures is in another unit than `from_iter`, because the pointer to the length then escapes.
- `BTreeMap::bulk_build_from_sorted_iter` is inlined when `btree::map`, `btree::node` and `btree::set` are in three units.
- The sort is called through a slot because `driftsort_main` for this key is an instance of a lower crate; the harness has the key in the crate `keys` for that.

Build devices, no claim about the node: 4 codegen units; weights (`Weight` for four library types, `own_weight`); `Glue` and `Share`, methods that use the same inline items as the modules of the raw vector and of the
set, so that rustc merges these modules into the unit of `alloc::vec`; collectors of three other row layouts; growth of two other layouts; the sort of a local key; the second crate; `#[inline(never)]`; one build per caller.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 9 equal body; 3 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Owned, ` | `0x1cf4750` | alloc (rustc-1.95.0-sysroot) _ZN5alloc11collections5btree6append178_$LT$impl$u20 (RE-002-node115-btree-bulk-link) | different body: 2121 bytes built, 1713 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-address-set-rebuilds/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-address-set-rebuilds/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
