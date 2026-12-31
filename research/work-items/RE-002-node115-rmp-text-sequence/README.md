# rmp-serde sequence writers for a list of texts and a list of text pairs

- Component: foundation; dependency: vendored-crates (rmp-serde 1.3.0). RE-002 #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `bdf0209e0c`.
- Claim status: observation for bytes, unwind data and call destinations; inference for the type arguments, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,848 bytes, 1,726 equal without masking) equal the functions that rustc 1.95.0 emits for the two harnesses in this packet. Before this packet neither range had a window in `research/catalogue/byte-coverage.json`.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x417c0b0..0x417c363` | 691 | main | `<&mut rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>> as serde::Serializer>::collect_seq::<&Vec<String>>`, type arguments are stand-ins (see Limits) |
| `0x419c5c0..0x419ca45` | 1,157 | pairs | `<&mut rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>> as serde::Serializer>::serialize_newtype_struct::<Vec<Pair>>` with `collect_seq` opened inside it; `Pair` is a stand-in |

Builds, both with features `ballast,byhand`, 4 codegen units, release profile with thin LTO and overflow checks:

| Build | Manifest | Package | Ballast writers |
| --- | --- | --- | ---: |
| main | `harness/Cargo.toml` | `rmp_text_seq` | 12 |
| pairs | `harness-pairs/Cargo.toml` | `rmp_pair_seq` | 14 (`src/ballast_names.rs`) |

## What the node shows

- One direct caller: `0x3be15cb` in `0x3be1330`, registered as `node115-fp-i3908-p02g-3be1330` (`Serialize` for `Annotation`, dex-registry). `src/node115-exchange-perp-dex-rmp` models that record with a field `k: Vec<String>`.
- The argument is read as pointer at `+0x8` and length at `+0x10`. Elements are 24 bytes; each is written with `write_str` (`0x41c6610`) from its pointer at `+0x8` and length at `+0x10`.
- The serializer has 24 bytes of writer before a 16-bit depth at `+0x18` and three configuration bytes at `+0x1a..+0x1d`, which fits an owned `Vec<u8>` writer.
- Lengths up to `u32::MAX` take `write_array_len` (`0x3d50540`). Longer ones take a 128-byte buffer and close through `MaybeUnknownLengthCompound::end` (`0x41acd70`, 160 call sites in the node).
- Three properties of the node function that most builds of the same source do not have:

| Property of `0x417c0b0` | Where |
| --- | --- |
| The compound is passed to `end` in place, without a 48-byte copy | `0x417c1a3` |
| Depth and configuration are read after the allocation of the buffer | `0x417c1f6..0x417c214` |
| Capacity of the buffer is tested once, `test rsi,rsi; jle`, on both exits that free it | error return and landing pad |

## What the node shows: `0x419c5c0`

- One direct caller: `0x44bfc6e` in `0x44bfa30`, registered as `action-wire RegisterQuestion MessagePack encoder`. Before the call it loads the field key `namedOutcomes` (`0x7d2d9d`, length `0xd` at `0x44bfc40`) and the struct name `UnvalidatedCollection` (`0x7d39d4`, length `0x15` at `0x44bfc63`), the name argument of `serialize_newtype_struct`.
- `RE-010-i3912-named-outcome-pairs-115` already gave the extent `0x419c5c0..0x419ca45` and the 48-byte element with eight `write_str` calls; its model with 48-byte rows compiled to 1,180 bytes, the one with 96-byte rows to 728 and 915. This packet adds the build that gives the node's 1,157 bytes.
- Elements are 48 bytes. Each is written as the byte `0x92` (array of two) pushed straight into the buffer, growing through `do_reserve_and_handle` (`0x43bd910`), then two `write_str` calls for pointer/length at `+0x8/+0x10` and `+0x20/+0x28`.
- The first element is written before the loop; the loop exists twice (direct writer and 128-byte buffer), so `write_str` has eight call sites.
- Two properties that most builds of the same source do not have:

| Property of `0x419c5c0` | Where |
| --- | --- |
| The result of every `write_str` call is tested (`cmp rax,0x2; jne`) | eight sites, first at `0x419c6c0` |
| Depth and configuration are read after the allocation of the buffer | after the `_rjem_malloc` call |

## Harness

- `harness/src/main.rs`: `Annotation` with `k: Vec<String>`, written through `rmp_serde::Serializer::new(Vec::new()).with_struct_map()`. Independent Rust; rmp-serde, rmp and serde are the versions of the lockfile.
- `harness-pairs/src/main.rs`: a record with `named_outcomes: UnvalidatedCollection<Vec<Pair>>`, `Pair(String, String)` a derived tuple struct, same serializer. The record's other fields do not reach the compared function.
- `Others` (two more sequences) gives `MaybeUnknownLengthCompound::end` several callers, so it stays a call.

## Build devices

None of these says anything about the crates or the unit count of the node. Each one produces one of the three properties above. Mechanisms are from `-Cremark=inline`, `-Zprint-mono-items=yes` and the LLVM IR of scratch builds of this harness; only the main build is recorded.

| Device | Effect before linking | Property |
| --- | --- | --- |
| `ballast`: 12 writer types for six functions of `rmp::encode`, with 4 units | `rmp::encode::str::write_str` is in the unit of `collect_seq`; `write_array_len` is not. My reading: the pointer into the compound that `write_str` receives is then known not to escape | no copy before `end`; single capacity test |
| `byhand`: a type that calls `serialize_seq` itself | `serialize_seq` and `maybe_unknown_len_compound` are `#[inline]`, so the unit of `ByHand` has its own copies and `UnknownLengthCompound::from` gets a second user outside the unit of `collect_seq`. It is then not private, and LLVM does not replace its pointer argument by loaded values. Seen in the IR: without `byhand` the loads of the depth (`i16`) and of the configuration (`i24`) stand before the call of `_rjem_malloc`, with it they do not | depth and configuration read after the allocation |

For `0x419c5c0` (build pairs) the same two devices act as follows. Unit placement is from `-Zprint-mono-items=yes` over ballast sizes 4 to 40 and 3 to 8 units (scratch sweep, not recorded).

| Device | Effect before linking | Property |
| --- | --- | --- |
| `ballast`: 14 writer types, 4 units | `write_str` and `write_str_len` are in the unit of the list writer; `write_array_len` and `write_marker` are in another one. With all of them in one unit (12 writers, 2 units, both features: 237 instructions against 273) the eight tests are gone. My reading: LLVM then sees that `write_str` returns `Ok` for every input and replaces the result at the call sites | `write_str` results tested |
| `byhand` | as above: `UnknownLengthCompound::from` external. Without it and with the placement above (the nohand4 control) the build differs in those loads and in the frame, 16 bytes larger for them (275 instructions against 273) | depth and configuration read after the allocation |

The caller (`serialize_field` of the record) must be in another unit than the list writer, otherwise the writer is opened inside it and no function of its own is emitted (seen at 12 writers, 4 units in scratch builds).

Controls (`control_builds.py`, one device dropped each; every one is rejected by the comparison):

| Build | Units | Function bytes |
| --- | ---: | ---: |
| main | 4 | 691 |
| units16: both devices | 16 | 728 |
| nohand4: no `ByHand` | 4 | 709 |
| noballast4: no ballast | 4 | 728 |
| plain16: neither device | 16 | 726 |

| Build | Units | Function bytes |
| --- | ---: | ---: |
| pairs | 4 | 1,157 |
| pairs-units16: both devices | 16 | 1,180 |
| pairs-nohand4: no `ByHand` | 4 | 1,192 |
| pairs-noballast4: no ballast | 4 | 1,147 |
| pairs-plain16: neither device | 16 | 1,180 |

The 1,180 bytes of the plain build are the size that `RE-010-i3912-named-outcome-pairs-115` reported for its model.

## What is compared

`verify.py` is the verifier of RE-001-node115-address-set-rebuilds, unchanged. For each function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field (13 in `0x417c0b0`, 22 in `0x419c5c0`) is resolved in the node to one address per symbol.

| Symbol | Node address | Harness body |
| --- | --- | --- |
| `rmp::encode::write_array_len::<Vec<u8>>` | `0x3d50540` | equal |
| `RawVecInner::reserve::do_reserve_and_handle::<Global>` (pairs only, 4 fields) | `0x43bd910` | equal |
| `alloc::raw_vec::handle_error` | `0x141e264` | equal |
| `panic_const_add_overflow` | `0x1681da0` | equal |
| `rmp::encode::str::write_str::<Vec<u8>>` | `0x41c6610` | 536 bytes built, 532 in the node |
| `MaybeUnknownLengthCompound::<Vec<u8>, _>::end` | `0x41acd70` | 293 bytes built, 298 in the node |
| `_Unwind_Resume` | `0x63f0a50` | table slot |
| `_rjem_malloc`, `_rjem_sdallocx` | `0x6355830`, `0x635de30` | not compiled by this harness |

The two callees with another body are tied to the node only by their place in the caller. The registry already has both addresses (`rmp (0.8.14) write_str`, `rmp-serde (1.3.0) MaybeUnknownLengthCompound ... end`).

## Limits

- The element type is known by layout and by the writer it is given to: any 24-byte type that serializes as text through pointer `+0x8` and length `+0x10` compiles to the same code. `String` is the simplest one and fits the caller's record.
- `StructMapConfig<DefaultConfig>` is a type argument that leaves no trace in the code of this function. It is taken from the caller, which writes field names.
- `Pair` is known by layout and output only: 48 bytes, two texts at `+0x8/+0x10` and `+0x20/+0x28`, written as a two-element array. Its name and those of the record's other fields are stand-ins. `UnvalidatedCollection` and `namedOutcomes` are texts the caller passes; the compared function does not use the name.
- The ballast sizes (12 and 14) differ between the two builds, so the two functions are not shown to come from one build. Each size only selects a unit placement.
- Other uncovered callers of `0x41acd70`: `0x41c1700`, `0x4129620`. Not examined.

## Reproduce

```
python3 -B research/work-items/RE-002-node115-rmp-text-sequence/verify.py --rebuild --controls
python3 -B research/work-items/RE-002-node115-rmp-text-sequence/control_builds.py
```

Output of both: `offline.log`.
