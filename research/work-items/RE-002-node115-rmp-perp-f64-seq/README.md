# rmp-serde sequence writer for a market-keyed map of f64 lists

- Component: foundation; dependency: vendored-crates (rmp-serde 1.3.0, rmp 0.8.14). RE-002 #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `bdf0209e0c`.
- Claim status: observation for bytes, unwind data, exception table and call destinations; inference for the type arguments, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** One complete function of the node (3,350 bytes, 3,205 equal without masking, 41 relocation fields bound, 108-byte exception table equal) equals the function that rustc 1.95.0 emits for the harness in this packet. Before this packet the range had no window in `research/byte-windows.json` or its shards.

| Node function | Bytes | Compiled function |
| --- | ---: | --- |
| `0x416c890..0x416d5a6` | 3,350 | `<&mut rmp_serde::Serializer<&mut FallibleWriter> as serde::Serializer>::collect_seq::<RingIter<Perp, Vec<f64>>>` |

Build: `harness/Cargo.toml`, binary `dated`, all eight features, release profile with thin LTO and overflow checks, 8 codegen units for the harness package.

## What the node shows

- One direct caller, `0x44da20b` in `0x44da080`, which `RE-007-node115-funding-tracker-rmp-ser-44da080` reconstructs as `FundingTracker::serialize`; that packet names the field `asset_to_premiums` and lists `0x416c890` as its sequence writer.
- The argument is a two-form iterator: tag 2 is a ring read as two slices of 32-byte pairs, otherwise a tree iterator stepped by `0x37c4880`. The key is at `+0x0` of a pair, the list (capacity, pointer, length) at `+0x8`.
- The length is known: `write_array_len` (`0x3d50270`) for the map, then one pair per element. Without a length the pairs go through a buffering serializer and `0x41c1700`, the pair writer for `Serializer<Vec<u8>>`.
- A pair is a tuple of two. The key goes to `0x41d16b0`, registered as an rmp-serde `Tuple::serialize_element`; it takes the key by pointer and writes it with `write_uint`. The list is written in place: `write_array_len`, then per item the marker `0xcb` and eight bytes in big-endian order (`bswap`).
- The f64 write is opened at three places for the fallible writer, each with two capacity checks (`finish_grow`, `0x43bd550`, six calls), and at one place for an owned buffer: four `0xcb` stores in all. There is no call to `rmp::encode::write_f64` or to `serialize_f64` (`0x4199450`, which exists as a function elsewhere).

Reading:

| Observation | Source shape |
| --- | --- |
| ring of pairs or tree, two slices | the ordered map of `RE-002-node115-rmp-ring-tree-sequences` |
| key through a shared tuple element writer that ends in `write_uint` | derived newtype over `usize` |
| `0xcb` and eight swapped bytes per item | `Vec<f64>` |
| f64 write opened at every site, the array length writer a call | `write_f64` is in the unit of `collect_seq` before the link and has other users; `write_array_len` is in another unit |

## Harness

- `harness/src/lib.rs`: `RingMap`/`RingIter` as in `RE-002-node115-rmp-ring-tree-sequences` (two-slice form), `Plain`, `write` (`rmp_serde::to_vec` and `to_vec_named`), `ByHand`.
- `harness/src/main.rs`: `Perp(usize)` with a derived writer; writes `Plain<RingMap<Perp, Vec<f64>>>`. The rest is build devices, one feature each.
- Independent Rust. rmp-serde, rmp and serde are the versions of the lockfile from the local registry cache; num-traits and autocfg are the vendored copies under `src/*/vendor` (`[patch.crates-io]`). `FallibleWriter` is rmp-serde's own writer inside `to_vec`.

Purpose of each device. `control_builds.py` leaves one out at a time and records only the resulting size of the function (next section); the effects named here were read from the inliner's remarks and the disassembly of intermediate builds and are not part of the recorded evidence.

| Feature | Device | Purpose |
| --- | --- | --- |
| `direct` | the same map through `Serializer<Vec<u8>>` | a second user for the pair writer of the buffered path, which is a call in the node |
| `f64s` | another struct with f64 fields | more users for the f64 element step, which the node opens at its three sites |
| `ballast` | 40 writer types calling the length writers of `rmp::encode` | size for that unit, so that `write_array_len` is defined outside the unit of `collect_seq` |
| `sink` | 300 element types for `Vec`, `RawVec` and slice functions | size for those units, for the same reason |
| `keyr` | another map with the same key | a second user for the key's tuple element writer; without it no standalone `collect_seq` of this type exists at 8 units |
| `byhand` | a sequence opened by hand | a second user of `UnknownLengthCompound::from` outside the unit of `collect_seq`; the node reads configuration and depth after the allocation |
| `bt` | the tree iterator step taken by address | a second user for the tree iterator step, which is a call in the node |
| `kref` | a pair holding a key reference | a caller that passes the key by a loaded pointer; without it no standalone `collect_seq` of this type exists at 8 units |

The package and binary names (`rmp_dated_signed`, `dated`) are those of the harness this one was derived from (`RE-002-node115-rmp-dated-signed-seq`, PR #139307) and were kept, because the build was proven under them.

## Controls

`control_builds.py`, one property changed each; every one is rejected by the comparison:

| Build | Change | Function bytes |
| --- | --- | ---: |
| main | | 3,350 |
| no-direct | feature `direct` off | 4,671 |
| no-f64s | feature `f64s` off | 2,066 |
| no-ballast | feature `ballast` off | 2,316 |
| no-sink | feature `sink` off | 2,294 |
| no-keyr | feature `keyr` off | no function of this name in the link |
| no-byhand | feature `byhand` off | 3,381 |
| no-bt | feature `bt` off | 3,230 |
| no-kref | feature `kref` off | no function of this name in the link |
| units7 | same source, 7 codegen units | 2,260 |
| units9 | same source, 9 codegen units | 2,316 |
| units16 | same source, 16 codegen units | 2,316 |

`verify.py --controls` additionally rejects 7 corrupted inputs (2 kinds not applicable to this packet).

## What is compared

`verify.py` is the verifier of RE-001-node115-address-set-rebuilds, unchanged. Length, all bytes outside the relocation fields, the unwind program and the exception table are equal. Every field is resolved in the node to one address per symbol.

| Symbol | Node address | Harness body |
| --- | --- | --- |
| `rmp::encode::write_array_len::<&mut FallibleWriter>` | `0x3d50270` | equal |
| `Tuple::<&mut FallibleWriter, _>::serialize_element::<&Perp>` | `0x41d16b0` | equal |
| `RawVecInner::finish_grow` | `0x43bd550` | equal |
| `RawVecInner::reserve::do_reserve_and_handle` | `0x43bd910` | equal |
| `alloc::raw_vec::handle_error` | `0x141e264` | equal |
| `panic_const_add_overflow` | `0x1681da0` | equal |
| `<(&Perp, &Vec<f64>) as Serialize>::serialize::<&mut Serializer<Vec<u8>>>` | `0x41c1700` | 1,133 bytes built, 1,150 in the node |
| `Tuple::<&mut FallibleWriter, _>::end` | `0x41d3f60` | 504 bytes built, 489 in the node |
| `MaybeUnknownLengthCompound::<&mut FallibleWriter, _>::end` | `0x41acea0` | 436 bytes built, 446 in the node |
| `btree_map::Iter::<Perp, Vec<f64>>::next` | `0x37c4880` | 500 bytes built, 532 in the node |
| `rmp::encode::uint::write_uint::<&mut FallibleWriter>` | `0x3d517e0` | 1,966 bytes built, 626 in the node |
| panic location `rmp-serde/src/encode.rs` 525:17 (`buf.elem_count += 1`), two fields | `0x6481ff8` | same file name in the crate, line and column |
| `_rjem_malloc`, `_rjem_sdallocx` | `0x6355830`, `0x635de30` | not compiled by this harness |
| `_Unwind_Resume` | `0x63f0a50` | table slot |

The callees with another body are tied to the node only by their place in the caller. They are recorded in `records.json` (`referents`) and not claimed.

## Limits

- `Perp`: only its place as first tuple element, its 8-byte size and the shared element writer `0x41d16b0` reach this function. The name follows `RE-007-node115-funding-tracker-rmp-ser-44da080`.
- The configuration type argument of the serializer leaves no trace in this function; the matched instance is the one of `rmp_serde::to_vec`.
- The eight features and the unit count select a build with the node's inlining decisions. They are not claims about the node's types, crates or build settings.
- `0x41c1700`, the pair writer for the buffered serializer, is not matched: this harness compiles it 17 bytes shorter (262 instructions against 269).
- Still uncovered in `0x4129000..0x41d6000` on this base: `0x4129620`, `0x413a030`, `0x41c1700`, and `0x417d5a0` and `0x41c7ed0`, which are pending in PRs #135341 and #139307.

## Reproduce

```
python3 -B research/work-items/RE-002-node115-rmp-perp-f64-seq/verify.py --rebuild --controls
python3 -B research/work-items/RE-002-node115-rmp-perp-f64-seq/control_builds.py
```

Output of both: `offline.log`.
