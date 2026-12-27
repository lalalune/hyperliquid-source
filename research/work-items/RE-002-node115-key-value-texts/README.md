# Key and value of every row of a string map, written as one text each

- Component: foundation; dependency: rust-alloc. Issues: #11390 (rust-alloc), #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b4d3b0b27b`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function(s) of the node (1,093 bytes, 1,032 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet; every differing byte lies in a relocation field. The harness text was written for this packet except for the allocator shim, which is adapted from tikv-jemallocator (see Origin). The types are stand-ins worked out from the binary, and the compared code is library code that the compiler emits for them. The map and its iterators are an enum of our own over the standard library's iterators. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Raw equal | Build | Compiled function |
| --- | ---: | ---: | --- | --- |
| `0x3d6cba0` | 1093 | 1032 | fmtrows | Vec::from_iter of the texts "key:value" of a borrowed ring-or-tree map of strings (format!) [stand-in map type] |

Builds: `fmtrows` is `harness/Cargo.toml`, target `fmtrows`, 4 units.

## What the function does

One `String` per row of a map from text to text, `format!("{k}:{v}")`, collected into a vector. The rows come from a ring of sorted entries or from a B-tree. The only caller is `0x44917e0`, which joins the texts with a separator.

## What the comparison fixes

- The format template is the one of `"{}:{}"`: two arguments with a colon between them.
- The map iterator is an enum over the two borrowing iterators, and neither its `next` nor `size_hint` has an inline hint.
- The B-tree `next` stays a call at both places. In a build with 16 units the compiler inlines it in the loop and the function has 1,536 bytes; with 4 units it does not. `f2`, `f3` and `f4` are further users of the map that give the B-tree iterator more callers. They and the unit count are build devices, not claims about the node.

## Not confirmed

- That key and value are `String`: the node reads pointer and length of a 24-byte value at both places and formats them with the function named below. `format!("{k}:{v}")` and `format!("{}:{}", k, v)` give the same bytes.
- The name of the map type.

## Referenced functions

| Compiled symbol | Node address | Registered as | Basis |
| --- | --- | --- | --- |
| `_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeINtNtCslNYArtu3iFV_5alloc3vec3VecNtNtBL_6string6StringEECs4T9PB9y` | `0x3d92cc0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr65drop_in_place$LT$alloc..vec..Vec$LT$alloc..string..String$GT$$GT$17h1e01f814fc51554cE [layout-equivalent typ | equal body |
| `_RINvNvMs2_NtCslNYArtu3iFV_5alloc7raw_vecINtB8_11RawVecInnerpE7reserve21do_reserve_and_handleNtNtBa_5alloc6Glo` | `0x43bd910` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle17h2a920b82417006b9E | equal body |
| `_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error` | `0x141e264` | rustc 1.95.0 _RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error | equal body |
| `_RNvNvNtCslNYArtu3iFV_5alloc3fmt6format12format_inner` | `0x141e3a0` | alloc (rustc-1.95.0-sysroot) _RNvNvNtCslNYArtu3iFV_5alloc3fmt6format12format_inner | equal body |
| `_RNvXs1i_NtCsgEmfK2I1SDS_4core3fmtRNtNtCslNYArtu3iFV_5alloc6string6StringNtB6_7Display3fmtCs4T9PB9yAkkw_7fmtro` | `0x44dbf70` | masked twin of FDE 0x1500960 (0x44dbf70) | equal body |
| `_RNvXsk_NtNtNtCslNYArtu3iFV_5alloc11collections5btree3mapINtB5_4IterNtNtBb_6string6StringB13_ENtNtNtNtCsgEmfK2` | `0x37c3fe0` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::iterator::Iterator>::next | same length, 24 fixed bytes differ |
| `_Unwind_Resume` | `0x63f0a50` | not registered | static or table |
| `_rjem_malloc` | `0x6355830` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_malloc | not compiled by this harness |
| `_rjem_sdallocx` | `0x635de30` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_sdallocx | not compiled by this harness |

## Origin and build options

- [harness/jem/src/lib.rs](harness/jem/src/lib.rs) is adapted from the published crate tikv-jemallocator 0.6.0, `src/lib.rs` (MIT OR Apache-2.0, Copyright (c) 2014 Alex Crichton;
  [license text](../../../src/node115-risk-spot-keyed-refresh/vendor/tikv-jemallocator-0.6.0/LICENSE-MIT)). The test that picks the alignment flag, the size and null assumptions, the calls
  chosen in `alloc`, `alloc_zeroed`, `dealloc` and `realloc` and the derive line of `Jemalloc` are upstream's. An earlier version of this README said that the whole harness text was written for this packet.
- `verify.py` passes `-Csymbol-mangling-version=v0` to rustc. Whether that option changes the bytes is not tested.
- The header line of that file was changed after the recorded build. No code line changed, and the harness has not been built again since.

## Replay

```sh
python3 -B research/work-items/RE-002-node115-key-value-texts/verify.py --controls   # stored bodies
python3 -B research/work-items/RE-002-node115-key-value-texts/verify.py --rebuild    # cross build with rustc 1.95.0, offline
```
