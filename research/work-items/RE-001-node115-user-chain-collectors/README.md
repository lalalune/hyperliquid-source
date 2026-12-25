# Collectors of the chained per-user iterators (0x2346690, 0x2369600, 0x236d510, 0x23792e0) and the iterator of one user (0x229c670, 0x229d8b0)

- Component: foundation; dependencies: rust-alloc, rust-core. Issues: #3906 #3920 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `5e68c7f937`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 6 complete functions of the node (6,900 bytes, 6,652 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x229c670` | 2,224 | user | `<core::iter::adapters::chain::Chain<core::iter::adapters::map::Map<core::iter::adapters::flatten::FlatMap<core::option::IntoIter<&node115_user_chain_c` |
| `0x229d8b0` | 2,224 | user | `<core::iter::adapters::chain::Chain<core::iter::adapters::map::Map<core::iter::adapters::flatten::FlatMap<core::option::IntoIter<&node115_user_chain_c` |
| `0x2346690` | 505 | pairs | `<alloc::vec::Vec<(node115_user_chain_collectors::map::Address, u64)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(node115_user_chain_coll` |
| `0x2369600` | 505 | pairs | `<alloc::vec::Vec<(node115_user_chain_collectors::map::Address, u64)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(node115_user_chain_coll` |
| `0x236d510` | 721 | user | `<alloc::vec::Vec<(u64, node115_user_chain_collectors::one::View)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(u64, node115_user_chain_co` |
| `0x23792e0` | 721 | user | `<alloc::vec::Vec<(u64, node115_user_chain_collectors::one::View)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(u64, node115_user_chain_co` |

Builds: `pairs` is `harness/Cargo.toml`, 5 units, flags `['--cfg', 'chain', '--cfg', 'winto', '--cfg', 'wmap', '--cfg', 'wchain', '--cfg', 'wown', '--cfg', 'growb']`; `user` is `harness/Cargo.toml`, 5 units, flags `['--cfg', 'one', '--cfg', 'winto', '--cfg', 'wmap', '--cfg', 'wchain', '--cfg', 'wone', '--cfg', 'growb']`.

Second copies of the collectors that RE-009-node115-abci-user-chain-iterators describes; that packet left these addresses open. The map and the two
iterator chains of the harness follow its probe.

- 0x2346690 and 0x2369600 (505 bytes each) collect all (user, id) pairs of two ring-or-tree maps of maps. They call the chain iterators 0x229cf20 and
  0x229bce0 and the shared `size_hint` 0x229e160. Callers: 0x2d2ec90 and 0x2d2e980. Row: 32 bytes, alignment 8.
- 0x236d510 and 0x23792e0 (721 bytes each) collect the converted rows of one user. They call the iterators 0x229c670 and 0x229d8b0 (2,224 bytes each, in this
  packet too) and `size_hint` 0x229e7c0. Row: 128 bytes. Observed in the row: the word at +0x08 is tested against 2 for the end of the iteration, so it is the tag of
  an optional word at +0x10; the landing pads free (pointer +0x20, capacity +0x18) with alignment 1, so +0x18 is a `String` or byte vector. The other words
  (+0x00 and +0x30 to +0x7f) are copied only. Field names are descriptive, the contents of the two conversion functions are stand-ins.
- 0x229c670 calls the conversion functions 0x2a81550 and 0x2a80cb0 (spot TWAP views), 0x229d8b0 calls 0x2a81a70 and 0x2a81140 (perpetual TWAP views). Both use the
  tree cursor steps 0x238ffe0 and 0x2385d50; first come the 104-byte values, then the 88-byte values.

Why the recorded copies at 0x5b86af0 and 0x5b798d0 differ from these: here `RawVecInner::try_allocate_in` is inlined into the collector before linking, so the
address of the first item is computed one block before the copy (`lea rax` and two loads through it). That needs the collector, `try_allocate_in` and the
closures in one codegen unit. In the copies at 0x5b.. the function arrives by ThinLTO import.

Build devices, no claim about the node: 5 codegen units; weights (`impl Weight` for `vec::IntoIter`, `iter::Map`, `iter::Chain` and one function in each of the
modules `chain` and `one`) that keep other units apart; `users::push_bytes`, which keeps size and alignment as arguments of `do_reserve_and_handle`;
`#[inline(never)]`. The cfg names in cases.json switch the parts on; `pairs` and `user` are two builds of the same source.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 20 referenced symbols: 10 different body; 6 equal body; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `node115_user_chain_collectors::one::view11` | `0x2a80cb0` | Spot TWAP trigger view, key and quantity scaling (RE-004-node115-spot-twap-placement) | different body: 282 bytes built, 1167 in the node |
| `node115_user_chain_collectors::one::view11` | `0x2a81140` | trigger perpetual TWAP trigger view, size and price scaling (RE-004-node115-perp-twap-trigger) | different body: 282 bytes built, 1029 in the node |
| `node115_user_chain_collectors::one::view13` | `0x2a81550` | Spot TWAP running view, key and quantity scaling (RE-004-node115-spot-twap-placement) | different body: 281 bytes built, 1304 in the node |
| `node115_user_chain_collectors::one::view13` | `0x2a81a70` | node115_perp_running_twap_record::twap::running_record [probe names] (RE-004-node115-perp-running-twap-record) | different body: 281 bytes built, 1202 in the node |
| `<core::iter::adapters::chain::Chain<core::iter::adapters::flatten::FlatMap<node115_user_ch` | `0x229bce0` | next of the chained iterator over user maps (dex_registry perp_dex sweep) (RE-009-node115-abci-user-chain-iterators) | different body: 2481 bytes built, 2442 in the node |
| `<core::iter::adapters::chain::Chain<core::iter::adapters::flatten::FlatMap<node115_user_ch` | `0x229cf20` | next of the chained iterator over user maps (dex_registry perp_dex sweep) (RE-009-node115-abci-user-chain-iterators) | different body: 2481 bytes built, 2442 in the node |
| `<alloc::collections::btree::map::Iter<u64, [u64; 11]> as core::iter::traits::iterator::Ite` | `0x2385d50` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 502 bytes built, 534 in the node |
| `<alloc::collections::btree::map::Iter<u64, [u64; 13]> as core::iter::traits::iterator::Ite` | `0x238ffe0` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 502 bytes built, 534 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-user-chain-collectors/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-user-chain-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
