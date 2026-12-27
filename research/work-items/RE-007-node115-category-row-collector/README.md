# RE-007 node #115: collector of (coin, category) rows over all perp DEXs

- Component: dex-registry; the body is generic library code (dependency rust-alloc) instantiated for the reader `0x2cf9fd0`. Issue: #3920.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data and call destinations; inference for all names and for the iterator's source text.
- Static comparison only. Neither the node nor the harness is run. No gate is requested.

**Result.** `0x2375e90` (1,111 bytes) equals `Vec::<(String, String)>::from_iter` that rustc 1.95.0 emits for the harness in this packet:
equal length, no differing byte outside the 13 relocation fields, equal unwind program and exception table. The stored body keeps its empty fields.

## What it does

The only caller is the `perpCategories` reader `0x2cf9fd0` (call at `0x2cfa09c`). It pairs the annotation stores (rows of 0x200 bytes, map at `+0x1e0`)
with the DEX states (rows of 0x510 bytes) and collects one row of two texts per annotation: the coin name and the category. Behavior was
established in [RE-015-i3921-perp-categories-115](../RE-015-i3921-perp-categories-115/README.md); this packet adds the machine code.

- The iterator is a `FlatMap` of 0xe8 bytes over a zip of two slices. Front and back part are L1Map iterators (deque slices or B-tree, tag 2 and 3 for
  "deque" and "none"), and the closure reference is the last word. The size hint sums both parts, and is exact only when the zip is finished.
- `next` is the function `0x22b45c0`, which stays out of line. A row is 0x30 bytes; the first capacity is the `None` niche.
- The first allocation has at least four rows; growth goes through `do_reserve_and_handle` `0x231e050` with (1, alignment 8, size 0x30).

## What decided the match

The landing pad after a failed first allocation frees the two buffers of the first row inline, while the in-loop pad calls the row's drop function.
With 16 codegen units rustc keeps `alloc::raw_vec` and `alloc::vec` in separate units: the first pad then calls the drop function too (1,099 bytes).
When `alloc::raw_vec` is merged into the unit of `alloc::vec` the build has the node's 1,111 bytes. The harness gets this with 4 units and the
functions of `harness/src/dev.rs`, which come from [RE-010-i3919-exchange-pair-collect-23516a0](../RE-010-i3919-exchange-pair-collect-23516a0/README.md).
Unit count and these functions are build devices, not claims about the node.

## Operands

`next` is bound only by its place: the harness compiles it to another length than the node's 1,880 bytes, so `0x22b45c0` is not claimed here.

<!-- referents -->
| Compiled symbol | #115 address | Registered there as | Compiled body |
| --- | --- | --- | --- |
| `_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNtCslNYArtu3iFV_5alloc3vec3VecTNtNtBL_6string6StringB1e_EEECsb` | `0x22fab20` | node115-w20-unattributed-a-22fab20 core (rustc-1.95.0-sysroot) _ZN4core3ptr74drop_in_place$LT$alloc..vec..Vec$ | equal body |
| `_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeTNtNtCslNYArtu3iFV_5alloc6string6StringBH_EECsbSRm0GwBvqc_30node1` | `0x22f9b50` | node115-fde-twin-22f9b50 core drop_in_place of two owned byte buffers called from c_staking_validator_lifecycl | equal body |
| `_RINvNvMs2_NtCslNYArtu3iFV_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6Glo` | `0x231e050` | node115-coll-w12-231e050 alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_rese | different body: 127 bytes built, 142 in the node |
| `_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error` | `0x141e264` | node115-std-141e264 rustc 1.95.0 _RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error | equal body |
| `_RNvXs1_NtNtNtCsgEmfK2I1SDS_4core4iter8adapters7flattenINtB5_7FlatMapINtNtB7_3zip3ZipINtNtNtBb_5slice4iter4Ite` | `0x22b45c0` | not registered | different body: 1983 bytes built, 1880 in the node |
| `_Unwind_Resume` | `0x63f0a50` | not registered | static or table |
| `_rjem_malloc` | `0x6355830` | node115-native-w3-tls-0315 tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_m | not compiled by this harness |
| `_rjem_sdallocx` | `0x635de30` | node115-native-w3-tls-0320 tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_s | not compiled by this harness |
| `memcpy` | `memcpy` | not registered | import |
<!-- end -->

## Harness

`ext` holds the layout models (DEX list, L1Map storage), `jem` the allocator calls with jemalloc's names. `annotations` is the
sibling reader with a stand-in row; it stands for a second user of the generic code and is not claimed.

## Reproduce

```sh
python3 -B research/work-items/RE-007-node115-category-row-collector/verify.py --rebuild --controls
```

`verify.py` alone replays the stored body. [offline.log](offline.log) is the output of the command above.
