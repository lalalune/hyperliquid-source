# rmp-serde element writer for a list of (time, signed transaction) pairs

- Component: foundation; dependency: vendored-crates (rmp-serde 1.3.0). RE-002 #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `bdf0209e0c`.
- Claim status: observation for bytes, unwind data, exception table and call destinations; inference for the type arguments, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** One complete function of the node (804 bytes, 731 equal without masking, 21 relocation fields bound, 64-byte exception table equal) equals the function that rustc 1.95.0 emits for the harness in this packet. Before this packet the range had no window in `research/byte-windows.json` or its shards; `RE-002-node115-p07-consthex-collectors` lists it as a callee that its harness does not reproduce.

| Node function | Bytes | Compiled function |
| --- | ---: | --- |
| `0x41c7ed0..0x41c81f4` | 804 | `Iterator::try_for_each::call`, the element closure of `<&mut rmp_serde::Serializer<&mut FallibleWriter> as serde::Serializer>::collect_seq::<&Vec<(Time, SignedTx)>>`; `SignedTx` is a stand-in (see Limits) |

Build: `harness/Cargo.toml`, binary `dated`, release profile with thin LTO and overflow checks, 16 codegen units. The same source at 4 and at 2 units also passes the comparison (measured once, not recorded); 8 and 1 do not (controls).

## What the node shows

- Two direct callers, `0x412b3e5` and `0x412b74d`, both in `0x412ad90`, registered as `collect_seq` over `Mempool::address_to_txs` (`L1Map<Address, Vec<(Time, SignedTx)>>`). The function writes one element of the inner list.
- Arguments: result slot, the sequence state, the element. The sequence state is rmp-serde's `MaybeUnknownLengthCompound`: a buffering serializer whose `Vec` capacity at `+0x0` holds the `None` niche, an element count (`u32`) at `+0x20`, the outer serializer at `+0x28`.
- With a buffer (`0x41c7f0c`): the element goes to `0x41b9500`, the pair writer for `Serializer<Vec<u8>>`, and the count is incremented with an overflow check (panic location `rmp-serde/src/encode.rs` 525:17).
- Without a buffer (`0x41c7efb`): the pair is written in place as a tuple of two. The serializer's byte mode is read at `+0xc`; unless it is `ForceAll` (2), `write_array_len(2)` (`0x3d50270`) is emitted at once, otherwise the tuple starts with an empty byte buffer.
- First element, at `+0x0`: `Tuple::serialize_element` (`0x41cfae0`).
- Second element, at `+0x10`, 336 bytes. If the tuple still buffers (`0x41c8021`): the value is cloned (`0x41f8060`, registered as `EthereumTxEnvelope<TxEip4844>::clone`), converted through the slot `0x64e22c0` (`0x176a1f0`, the signed envelope conversion of `RE-011-node115-evm-signed-wire-176a1f0`) into a 304-byte record, and that record is dropped (`0x42330f0`, `drop_in_place::<TransactionSignedWire>`) without a writer call in between. Then the buffered bytes are flushed: `write_array_len`, one `write_uint` (`0x3d517e0`) per byte, free.
- Then (`0x41c80d9`) the value is cloned and converted again, the record is written by `0x44f18f0` (`Serialize for TransactionSignedWire`), dropped, and `Tuple::end` (`0x41d3f60`) closes the pair.

Reading:

| Observation | Source shape |
| --- | --- |
| clone, conversion, writer, drop in this order, twice | `#[serde(into = "...")]` on the transaction: serde writes `Into::into(Clone::clone(self))` |
| no writer call between the first conversion and the drop | rmp-serde first offers a tuple element to a serializer that accepts only bytes; the wire record's writer is a derived struct writer, which that serializer refuses at once, so the call folds to an error |
| the transaction's own writer is opened in this function, the wire record's writer (`0x44f18f0`) is a call | the wire record's writer has other users; with one user it is opened inside the transaction's writer, which then stays a call here (control `noholder`, 727 bytes) |
| `Tuple::serialize_element` for the time is a call | it is shared with other tuples (control `notuple`, 526 bytes) |

## Harness

- `harness/src/lib.rs`: `RingMap`/`RingIter` as in `RE-002-node115-rmp-ring-tree-sequences` (two-slice form), `User` (20 bytes, impl-serde hex), `Time` (chrono 0.4.38 `NaiveDateTime` in two derived newtypes, as in `RE-002-node115-p07-mempool-address-txs`), `Plain`, `write` (`rmp_serde::to_vec` and `to_vec_named`).
- `harness/src/main.rs`: `SignedTx` (336 bytes, align 16, `#[serde(into = "Wire")]`), `Wire` (304 bytes, derived writer), `WireHolder`; writes `Plain<RingMap<User, Vec<(Time, SignedTx)>>>`. Clone, conversion and the wire record's destructor are `extern "Rust"` declarations, as in `RE-001-node115-dated-signed-pair`: they give the three call forms of the node (direct, through a slot, direct) and are not modelled. The transaction model sits in the binary crate; in the library crate clone and drop are reached through slots (measured, 186 of 186 instructions with 5 call forms different).
- Independent Rust. rmp-serde, rmp, serde and impl-serde are the versions of the lockfile from the local registry cache; chrono, num-traits and autocfg are the vendored copies under `src/*/vendor` (`[patch.crates-io]`). `FallibleWriter` is rmp-serde's own writer inside `to_vec`.

## Controls

`control_builds.py`, one property changed each, 16 units unless stated; every one is rejected by the comparison:

| Build | Change | Function bytes |
| --- | --- | ---: |
| main | | 804 |
| noholder | the wire record's writer has one user | 727 |
| notuple | no other pair that starts with the time | 526 |
| units8 | same source, 8 codegen units | 940 |
| units1 | same source, 1 codegen unit | 913 |

`verify.py --controls` additionally rejects 7 corrupted inputs (2 kinds not applicable to this packet).

## What is compared

`verify.py` is the verifier of RE-001-node115-address-set-rebuilds, unchanged. Length, all bytes outside the relocation fields, the unwind program and the exception table are equal. Every field is resolved in the node to one address per symbol.

| Symbol | Node address | Harness body |
| --- | --- | --- |
| `<&(Time, SignedTx) as Serialize>::serialize::<&mut Serializer<Vec<u8>>>` | `0x41b9500` | equal |
| `Tuple::<&mut FallibleWriter, _>::serialize_element::<Time>` | `0x41cfae0` | equal |
| `Tuple::<&mut FallibleWriter, _>::end` | `0x41d3f60` | equal |
| `rmp::encode::write_array_len::<&mut FallibleWriter>` | `0x3d50270` | equal |
| `panic_const_add_overflow`, `panic_in_cleanup` (slots `0x64df520`, `0x64df4c0`) | `0x1681da0`, `0x1680cab` | equal |
| `rmp::encode::uint::write_uint::<&mut FallibleWriter>` | `0x3d517e0` | 1,966 bytes built, 626 in the node |
| `<Wire as Serialize>::serialize` for the direct serializer | `0x44f18f0` | 2,278 bytes built, 721 in the node (stand-in record) |
| `<SignedTx as Clone>::clone` | `0x41f8060` | declaration only (6 bytes built, 4,438 in the node) |
| `<Wire as Drop>::drop`, in the place of `drop_in_place::<TransactionSignedWire>` | `0x42330f0` | declaration only (6 bytes built, 637 in the node) |
| `signed` (conversion), through the slot `0x64e22c0` | `0x176a1f0` | not compiled by this harness |
| panic location `rmp-serde/src/encode.rs` 525:17 (`buf.elem_count += 1`) | `0x6481ff8` | same file name in the crate, line and column |
| `_rjem_sdallocx`, through the slot `0x64df4a0` | `0x635de30` | not compiled by this harness |
| `_Unwind_Resume` | `0x63f0a50` | table slot |

The callees with another body are tied to the node only by their place in the caller. `0x41b9500` is registered on main as a copy of `0x530ffc0` with its type not established; in this harness the pair writer for the buffered serializer over the same two types compiles to a body equal to it outside its own relocation fields. That is recorded in `records.json` (`referents`) and not claimed as a window.

## Limits

- `SignedTx` and `Wire` are storage stand-ins: size and alignment, the `into` conversion order, the refusal of the wire record by the bytes-only serializer and the fact that clone, conversion, drop and the wire record's writer are calls reach the compared function. Nothing else about the transaction is reconstructed; the four callees are the registered node functions named above.
- `Time`: only its place as first tuple element (`+0x0`, second element at `+0x10`) and the shared element writer `0x41cfae0` reach this function.
- The configuration type argument of the serializer leaves no trace in this function; the matched instance is the one of `rmp_serde::to_vec`.
- `WireHolder`, the extra `(Time, u64)` list and the unit count select a build with the node's inlining decisions. They are not claims about the node's types or build.
- Still uncovered in `0x4129000..0x41d6000` on this base: `0x4129620`, `0x413a030`, `0x416c890`, `0x41c1700`, and `0x417d5a0`, which is pending in PR #135341.

## Reproduce

```
python3 -B research/work-items/RE-002-node115-rmp-dated-signed-seq/verify.py --rebuild --controls
python3 -B research/work-items/RE-002-node115-rmp-dated-signed-seq/control_builds.py
```

Output of both: `offline.log`.
