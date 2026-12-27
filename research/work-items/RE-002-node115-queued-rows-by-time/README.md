# The rows that wait for a time: moving them out of the map and dropping the empty times

- Component: foundation; dependency: rust-core for `0x3d73f20`, rust-alloc for `0x3d6c090` and `0x4550060`. Issues: #11390 (rust-std, rust-core, rust-alloc), #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `4a5390a810`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete function(s) of the node (3,249 bytes, 3,029 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet; every differing byte lies in a relocation field. The harness text was written for this packet except for the allocator shim, which is adapted from tikv-jemallocator (see Origin). The types are stand-ins worked out from the binary, and the compared code is library code that the compiler emits for them. The map and its iterators are an enum of our own over the standard library's iterators. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Raw equal | Build | Compiled function |
| --- | ---: | ---: | --- | --- |
| `0x3d73f20` | 885 | 829 | flat | FlatMap::next over the owned (time, vector of 0x148-byte rows) entries of a ring-or-tree map [stand-in types] |
| `0x3d6c090` | 893 | 837 | flat | Vec::from_iter of the 0x148-byte rows of all times of a ring-or-tree map (FlatMap) [stand-in types] |
| `0x4550060` | 1471 | 1363 | keep | VecDeque::retain that drops the (time, vector of 0x148-byte rows) entries whose vector is empty [stand-in types] |

Builds: `flat` is `harness/Cargo.toml`, target `flat`, 16 units; `keep` is `harness/Cargo.toml`, target `keep`, 16 units.

## What the functions do

The node keeps rows of 0x148 bytes in a map from a 12-byte key to a vector of rows. The map is a ring of sorted entries while it is small and a B-tree when it is large.

- `0x3d73f20` is `next` of `into_iter().flat_map(|(_, rows)| rows)`: the open vector first, then the next entry of the ring or the tree, then the vector opened from the back.
- `0x3d6c090` collects that iterator into one vector. It is called from `0x3bed8a0` and `0x3d5ed10`.
- `0x4550060` is `retain` of the ring with the test that the vector is not empty, with `truncate` and the entry drops inlined. It is called from `0x3bec320`.

## What the comparison fixes

- The iterator of the map is an enum over the two owning iterators, its `next` has no inline hint, and it is fused: `FlatMap::next` never clears it. With `#[inline]` on `next` the function has 845 bytes, without `FusedIterator` 994 bytes. `Either` of the published crate `either` 1.19.0 in place of our enum gives the same bytes, so the comparison does not tell which of the two the node uses.
- The first word of a row is 0 or 1 and the value 2 marks the absent row.
- The part at +0x10 of a row has a large destructor of its own. A stand-in with a small destructor moves two operands of `0x3d6c090`.
- The node has two bodies of that destructor, and both are used here. `0x3d58190` (4,295 bytes) is called by `0x3d65210`, the drop of `vec::IntoIter` of rows, which `0x3d73f20` calls
  at five places and `0x3d8d210`, the drop of the whole `FlatMap`, reaches at four. `0x3d8e910` (4,365 bytes) is called by `0x3d6c090` and `0x4550060` themselves and by the vector and
  entry drops `0x3d94f90`, `0x452bd10` and `0x452fad0`. The registry names both as drop glue of the same action type. The harness has one `Action` type and does not explain the two bodies.

## Not confirmed

- What an equal callee calls. "Equal body" in the table below compares a callee outside its relocation fields; the callees of that callee are not compared. `0x3d65210` and `0x3d8d210`
  have equal bodies, but nothing here shows that they reach the same action drop in our build as in the node.

- The key type: 12 bytes with alignment 4, moved but never compared here. The harness uses three 32-bit words, the layout of a date and time.
- The row type. `Queued` and `Action` are stand-ins. The registered row of `0x3d8e910` calls that part an action; our enum has other variants, so the callee is bound by its place.
- `retain` or `retain_mut`: both give the same bytes.
- `RawVec::reserve` and the other library callees have the basis given in the table.

## Referenced functions

| Compiled symbol | Node address | Registered as | Basis |
| --- | --- | --- | --- |
| `_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNtCslNYArtu3iFV_5alloc3vec3VecNtCs7BVQHUxKspO_4flat6QueuedEEB1` | `0x3d94f90` | core (rustc 1.95.0) drop_in_place::<Vec<T>>, element size 0x148, align 8, out-of-line drop of the field at offset 0x10 [layout-equivalent representati | equal body |
| `_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNtNtNtB4_4iter8adapters7flatten7FlatMapINtCs7BVQHUxKspO_4flat8` | `0x3d8d210` | core::ptr::drop_in_place::<FlatMap<L1Map IntoIter<K, Vec<T>>, Vec<T>, closure>>: L1Map owning iterator (tag word 3 = fused None, 2 = VecDeque arm with | equal body |
| `_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNvMs3_NtNtCslNYArtu3iFV_5alloc11collections9vec_dequeINtBP_8Ve` | `0x452fad0` | core (rustc-1.95.0-sysroot) drop_in_place of VecDeque::Dropper for a row layout read from the node [stand-in types] (0x452fad0) | equal body |
| `_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNtCs7BVQHUxKspO_4flat6ActionEBI_.llvm.8207935250907088386` | `0x3d8e910` | drop glue of a first-party type (_ZN4core3ptr67drop_in_place$LT$node115_alt_trading_action_deserialize..Action$GT$) | different body: 920 bytes built, 4365 in the node |
| `_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNtCs9t6LthmZrEP_4keep6ActionEBI_.llvm.2107083801503767947` | `0x3d8e910` | drop glue of a first-party type (_ZN4core3ptr67drop_in_place$LT$node115_alt_trading_action_deserialize..Action$GT$) | different body: 920 bytes built, 4365 in the node |
| `_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeTNtCs9t6LthmZrEP_4keep4TimeINtNtCslNYArtu3iFV_5alloc3vec3VecNtBJ_` | `0x452bd10` | core (rustc 1.95.0) drop_in_place of a struct with 2 plain words then Vec<T>, T of 0x148 bytes, align 8, out-of-line drop of the field at 0x10 [layout | equal body |
| `_RINvNvMs2_NtCslNYArtu3iFV_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6Glo` | `0x43bd910` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h2a920b82417006b9E | equal body |
| `_RNvMsz_NtNtNtCslNYArtu3iFV_5alloc11collections5btree3mapINtB5_8IntoIterNtCs7BVQHUxKspO_4flat4TimeINtNtBb_3vec` | `0x390ae50` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next | same length, 769 fixed bytes differ |
| `_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup` | `0x1680cab` | rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core9panicking5panic` | `0x1680e60` | rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking5panic | equal body |
| `_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error` | `0x141e264` | rustc 1.95.0 _RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error | equal body |
| `_RNvXs1_NtNtNtCsgEmfK2I1SDS_4core4iter8adapters7flattenINtB5_7FlatMapINtCs7BVQHUxKspO_4flat8IntoIterNtB17_4Tim` | `0x3d73f20` | not registered | equal body |
| `_RNvXse_NtNtCslNYArtu3iFV_5alloc3vec9into_iterINtB5_8IntoIterNtCs7BVQHUxKspO_4flat6QueuedENtNtNtCsgEmfK2I1SDS_` | `0x3d65210` | alloc (rustc-1.95.0-sysroot) drop for an L1Map row layout [stand-in types] (0x3d65210) | equal body |
| `_Unwind_Resume` | `0x63f0a50` | not registered | static or table |
| `_rjem_malloc` | `0x6355830` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_malloc | not compiled by this harness |
| `_rjem_sdallocx` | `0x635de30` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_sdallocx | not compiled by this harness |
| `memcpy` | `memcpy` | import | import |

## Origin and build options

- `0x3d73f20` is code of the core library: the compiled symbol is `<core::iter::adapters::flatten::FlatMap as Iterator>::next`. The window was first registered with the dependency
  rust-alloc; rust-core is right, as in the registered `FlatMap::next` rows `0x1657b50`, `0x22b4d20` and `0x3d73d00`.

- [harness/jem/src/lib.rs](harness/jem/src/lib.rs) is adapted from the published crate tikv-jemallocator 0.6.0, `src/lib.rs` (MIT OR Apache-2.0, Copyright (c) 2014 Alex Crichton;
  [license text](../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/LICENSE-MIT)). The test that picks the alignment flag, the size and null assumptions, the calls
  chosen in `alloc`, `alloc_zeroed`, `dealloc` and `realloc` and the derive line of `Jemalloc` are upstream's. An earlier version of this README said that the whole harness text was written for this packet.
- `verify.py` passes `-Csymbol-mangling-version=v0` to rustc. Whether that option changes the bytes is not tested.
- The header line of that file was changed after the recorded build. No code line changed, and the harness has not been built again since.

## Replay

```sh
python3 -B research/work-items/RE-002-node115-queued-rows-by-time/verify.py --controls   # stored bodies
python3 -B research/work-items/RE-002-node115-queued-rows-by-time/verify.py --rebuild    # cross build with rustc 1.95.0, offline
```
