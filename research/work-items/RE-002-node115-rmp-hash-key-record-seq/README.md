# rmp-serde sequence writer over a ring-or-tree map with a newtype hash key and a 128-byte record

- Component: foundation; dependency: vendored-crates (rmp-serde 1.3.0). RE-002 #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `bdf0209e0c`.
- Claim status: observation for bytes, unwind data, exception table and call destinations; inference for the type arguments, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** One complete function of the node (1,468 bytes, 1,388 equal without masking, 22 relocation fields bound, 36-byte exception table equal) equals the function that rustc 1.95.0 emits for the harness in this packet. Before this packet the range had no window in `research/byte-windows.json` or its shards.

| Node function | Bytes | Compiled function |
| --- | ---: | --- |
| `0x417d5a0..0x417db5c` | 1,468 | `<&mut rmp_serde::Serializer<&mut FallibleWriter> as serde::Serializer>::collect_seq::<RingIter<HashKey, Rec16>>`; `RingIter`, `HashKey` and `Rec16` are stand-ins (see Limits) |

Build: `harness/Cargo.toml`, binary `keyed`, release profile with thin LTO and overflow checks, feature `other`, 16 codegen units. The same source at 4 units also passes the comparison (measured once, not recorded).

## What the node shows

- One direct caller: `0x3d30ba9` in `0x3d30a90`, registered as `ABCI rmp_serde SerializeStruct::serialize_field, key proposals, L1Map with 160-byte rows ... staking struct write`. It writes the 9-byte key `proposals` (`0x7ba01a`) with `write_str` and then calls this function.
- The iterator argument has a 32-bit tag at `+0x0`: 2 selects two slices of 160-byte elements (`+0x8..+0x10`, `+0x18..+0x20`), otherwise a B-tree iterator with its length at `+0x40`, advanced by `0x37c2cc0`. This is the ring-or-tree map of `RE-002-node115-rmp-ring-tree-sequences`, whose ten matched siblings lie at `0x4136270..0x4197630`.
- An element is a key of 32 bytes at `+0x0` and a value at `+0x20` (128 bytes). Each element is written as an array of two.
- The key is formatted by `impl_serde::serialize::to_hex_raw` (`0x2eabb50`, through the slot `0x64e4d08`) into a 66-byte buffer from 32 bytes, then written with `write_str`.
- The value is passed by reference to `0x3c32760` (direct writer) or `0x3c322c0` (128-byte-buffer writer). Both have this function as their only direct caller.
- Lengths up to `u32::MAX` take `write_array_len` (`0x3d50270`); longer ones take the buffer and close through `MaybeUnknownLengthCompound::end` (`0x41acea0`).

Two properties separate this function from its matched sibling `0x414b670` (32-byte hex key, `RE-002-node115-rmp-ring-tree-sequences`):

| Property of `0x417d5a0` | Where | Reading |
| --- | --- | --- |
| `to_hex_raw` is called once per writer (`0x417d880`, `0x417d93b`). For its direct writer `0x414b670` calls it twice: the first call (`0x414b91b`) is on the path where the serializer's byte mode is `ForceAll` (`cmp BYTE PTR [rbx+0xc],0x2` at `0x414b8b2`), where rmp-serde first offers each tuple element to a serializer that accepts only bytes, and is followed by `write_array_len` | `0x417d7ca..0x417d7e0`: that path goes straight to `write_array_len` | The key's writer refuses the bytes-only serializer before it formats anything. A derived newtype does that: it calls `serialize_newtype_struct`, which the bytes-only serializer rejects. With the identifier itself as key (control `barekey`) the extra call is there and the function has 1,581 bytes |
| The pair writer for the buffered output is opened inside this function (`0x92` pushed at `0x417d8fe`, then `to_hex_raw`, `write_str::<Vec<u8>>`, the value writer and `Tuple::end` `0x41d4150`). `0x414b670` calls an out-of-line pair writer there | `0x417d8f9..0x417d9ac` | The pair writer for the buffered serializer has one user. In the harness the map therefore occurs only in a struct without a flattened part |

## Harness

- `harness/src/lib.rs`: `RingMap`/`RingIter` as in `RE-002-node115-rmp-ring-tree-sequences` (two-slice form), `Hash` (32 bytes, impl-serde hex), `HashKey(Hash)` with derived `Serialize`, `Rec16` (sixteen `u64` fields, derived `Serialize`), `Plain` and `Flat` structs, `write` (`rmp_serde::to_vec` and `to_vec_named`).
- `harness/src/main.rs`: writes `Plain<RingMap<HashKey, Rec16>>` and, with feature `other`, `Flat<RingMap<User, u32>>`.
- Independent Rust; rmp-serde, rmp, serde and impl-serde are the versions of the lockfile. `FallibleWriter` is rmp-serde's own writer inside `to_vec`.

## Build device and controls

`other` (a second map, inside a struct with a flattened part) says nothing about the node's types. Without it the list writer keeps its element closure as a call and has 1,102 bytes; I did not trace why the second map changes that.

Controls (`control_builds.py`, one property changed each, 16 units unless stated; every one is rejected by the comparison):

| Build | Change | Function bytes |
| --- | --- | ---: |
| main | | 1,468 |
| noother | no second map | 1,102 |
| barekey | key is the 32-byte identifier itself | 1,581 |
| opaque | value writer marked `#[inline(never)]`, so its instance for the bytes-only serializer is a call as well | 1,683 |
| units2 | same source, 2 codegen units | 1,663 |

`verify.py --controls` additionally rejects 7 corrupted inputs (2 kinds not applicable to this packet).

## What is compared

`verify.py` is the verifier of RE-001-node115-address-set-rebuilds, unchanged. Length, all bytes outside the relocation fields, the unwind program and the exception table are equal. Every field is resolved in the node to one address per symbol.

| Symbol | Node address | Harness body |
| --- | --- | --- |
| `rmp::encode::write_array_len::<&mut FallibleWriter>` | `0x3d50270` | equal |
| `rmp::encode::str::write_str::<&mut FallibleWriter>` | `0x41c6110` | equal |
| `rmp::encode::str::write_str::<Vec<u8>>` | `0x41c6610` | equal |
| `RawVecInner::reserve::do_reserve_and_handle::<Global>` | `0x43bd910` | equal |
| `MaybeUnknownLengthCompound::<&mut FallibleWriter, _>::end` | `0x41acea0` | equal |
| `impl_serde::serialize::to_hex_raw`, through the slot `0x64e4d08` | `0x2eabb50` | equal |
| `alloc::raw_vec::handle_error` | `0x141e264` | equal |
| `panic_const_add_overflow` | `0x1681da0` | equal |
| `Tuple::<&mut FallibleWriter, _>::end` | `0x41d3f60` | 504 bytes built, 489 in the node |
| `Tuple::<Vec<u8>, _>::end` | `0x41d4150` | 346 bytes built, 324 in the node |
| `btree_map::Iter::<HashKey, Rec16>::next` | `0x37c2cc0` | 522 bytes built, 554 in the node |
| `<Rec16 as Serialize>::serialize` for the direct serializer | `0x3c32760` | 914 bytes built, 789 in the node (stand-in record) |
| `<Rec16 as Serialize>::serialize` for the buffered serializer | `0x3c322c0` | 1,238 bytes built, 1,171 in the node (stand-in record) |
| panic location `rmp-serde/src/encode.rs` 525:17 (`buf.elem_count += 1`) | `0x6481ff8` | same file name in the crate, line and column |
| `_Unwind_Resume` | `0x63f0a50` | table slot |
| `_rjem_malloc`, `_rjem_sdallocx` | `0x6355830`, `0x635de30` | not compiled by this harness |

The callees with another body are tied to the node only by their place in the caller. The registry already has `0x3c32760` (`Staking Proposal MessagePack writer`) and `0x3c322c0` (`staking Proposal::serialize for owned rmp_serde::Serializer<Vec<u8>, ...>`).

## Limits

- `HashKey`: the node shows a 32-byte key written as 66 characters of hex text whose writer refuses the bytes-only serializer without formatting. A derived newtype over an impl-serde fixed hash compiles to exactly this; another writer with the same two properties would too. The name is a stand-in.
- `Rec16`: only its size (128 bytes, from the 160-byte element and the value offset `+0x20`), the fact that its writer for the bytes-only serializer folds to an error and that its two real writers are calls reach the compared function. Its fields are stand-ins; the node's record writers at `0x3c32760` and `0x3c322c0` have other bodies and are not reconstructed here.
- The configuration type argument of the serializer leaves no trace in this function; the matched instance is the one of `rmp_serde::to_vec`.
- `RingIter` is the stand-in of `RE-002-node115-rmp-ring-tree-sequences`; its limits apply.
- Feature `other` and the unit count (16 and 4 pass, 2 does not) select a build in which the element closure is opened inside the list writer. They are not claims about the node's build.
- Still uncovered in `0x4129000..0x41d6000`: `0x4129620`, `0x413a030`, `0x416c890`, `0x41c1700`, `0x41c7ed0`.

## Reproduce

```
python3 -B research/work-items/RE-002-node115-rmp-hash-key-record-seq/verify.py --rebuild --controls
python3 -B research/work-items/RE-002-node115-rmp-hash-key-record-seq/control_builds.py
```

Output of both: `offline.log`.
