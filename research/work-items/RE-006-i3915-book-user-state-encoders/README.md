# Writers of one user's book state with the copy folded in (0x59160a0 to 0x5917cd0)

- Component: orderbook; dependencies: none. Issue: #3915.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a62db8fae4`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type and function names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 6 complete functions of the node (7,622 bytes, 6,979 equal without masking) equal the function that rustc 1.95.0 emits for the harness. Its source is independent code.

| Node function | Bytes | Equal without masking | Relocation fields |
| --- | ---: | ---: | ---: |
| `0x59160a0` | 1417 | 1301 | 32 |
| `0x5916b60` | 1560 | 1455 | 31 |
| `0x59176b0` | 1560 | 1455 | 31 |
| `0x5917cd0` | 1417 | 1301 | 32 |
| `0x5917360` | 834 | 733 | 29 |
| `0x5916810` | 834 | 734 | 29 |

The source is `harness/k/src/lib.rs`, `Serialize for User<M>`: copy the state, convert the copy into its wire form, write that with the derived
writer. The packets RE-006-node115-book-user-writers, -tovec and -pretty have the same source for twelve functions at 0x23f... and 0x38c...; there the
node calls the copy. In the six functions here the copy is part of the writer.

| Node function | Writer | Conversion called | Wire form dropped by |
| --- | --- | --- | --- |
| `0x59160a0` | rmp-serde with the buffer of `to_vec` (`FallibleWriter`) | 0x58c2910 | 0x5958460 |
| `0x5916b60` | rmp-serde with an owned `Vec<u8>` | 0x58c2910 | 0x5958460 |
| `0x5917360` | serde_json `PrettyFormatter` into a `Vec<u8>` | 0x58c2910 | 0x5958460 |
| `0x59176b0` | rmp-serde with an owned `Vec<u8>` | 0x58c27a0 | 0x59585a0 |
| `0x5917cd0` | rmp-serde with the buffer of `to_vec` | 0x58c27a0 | 0x59585a0 |
| `0x5916810` | serde_json `PrettyFormatter` into a `Vec<u8>` | 0x58c27a0 | 0x59585a0 |

What the node code shows:

- The state is 0x58 bytes: a ring of 8-byte values at +0x0 (`r`), a map at +0x20 (`u`; first word i64::MIN is the B-tree form, else a ring of rows)
  and a B-tree set of 8-byte values at +0x40 (`b`). It is copied in the order `b`, `r`, `u`.
- The wire form has four keys in the order `b`, `r`, `U`, `u`. `U` is optional: nil in MessagePack when it is absent, rows of 0xe0 bytes otherwise.
- The conversion can unwind. The exception tables have a call site without a landing pad for it, and only a conversion that can panic gives that. With
  that change this source also gives the twelve older functions the tables of the node (RE-006-i3915-orderbook-unwind-data); their packets compared code only.
- An allocation that fails while `to_vec` writes becomes an I/O error of kind `OutOfMemory` (0x2600000003), as in rmp-serde 1.3.0.

Inferred: all type names, that the two groups are the perpetual and the spot market (as in RE-006-book-convert-3877250), and that `U` is an older form
of `u`. The element types only have the observed sizes.

Build devices: the marker types `Folded` and `Called`, which decide whether the copy is inlined; the `assert!` on a hidden value in the stand-in of the
conversion; `#[inline(never)]` on that stand-in. The function list of the order book called these six "decoder of the book user state"; they are writers.

## What is compared

Length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node to one address per
symbol; panic locations by file, line and column. `cases.json` holds the bindings, `records.json` every field. 48 corrupted inputs are rejected, 6 kinds
of corruption do not apply.

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp[7a4e6b0cd64678b4]::encode::write_map_len::<&mut rmp_serde[522a731b89bfa392]::encode::FallibleWriter>` | `0x57ce100` | rmp (0.8.14) _ZN3rmp6encode13write_map_len17heb2fb4c9de3aa6e8E (foundation) | different body: 713 bytes built, 735 in the node |
| `rmp[7a4e6b0cd64678b4]::encode::write_array_len::<&mut rmp_serde[522a731b89bfa392]::encode::FallibleWriter>` | `0x57ceba0` | rmp (0.8.14) _ZN3rmp6encode15write_array_len17h8c8a0d4422fbfa4aE (foundation) | different body: 713 bytes built, 735 in the node |
| `core[c1f1a4ba060b9bfa]::ptr::drop_in_place::<book_ser[6a0b589655da24c9]::Wire<book_ser[6a0b589655da24c9]::Called<l1map_ser_bin[3804e5e2adfe1543]::Perp>>>` | `0x5958460` | core (rustc 1.95.0) core::ptr::drop_in_place<F2> [layout-equivalent representative types;  (foundation) | different body: 236 bytes built, 316 in the node |
| `core[c1f1a4ba060b9bfa]::ptr::drop_in_place::<book_ser[6a0b589655da24c9]::Wire<book_ser[6a0b589655da24c9]::Called<l1map_ser_bin[3804e5e2adfe1543]::Perp>>>` | `0x59585a0` | core (rustc 1.95.0) core::ptr::drop_in_place<F2> [layout-equivalent representative types;  (foundation) | different body: 236 bytes built, 316 in the node |
| `rmp[7a4e6b0cd64678b4]::encode::str::write_str::<alloc[fdfd2bd8633a6659]::vec::Vec<u8>>` | `0x57cf5d0` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h3f249a222d9295f5E (foundation) | different body: 532 bytes built, 650 in the node |
| `rmp[7a4e6b0cd64678b4]::encode::str::write_str::<&mut rmp_serde[522a731b89bfa392]::encode::FallibleWriter>` | `0x57cf860` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17he1ebbe7c18acdf3dE (foundation) | different body: 1270 bytes built, 1201 in the node |
| `<alloc[fdfd2bd8633a6659]::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc[fdfd2bd8633a6659]::alloc::Global>` | `0x5963a10` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do_reserve_a (foundation) | equal body |
| `<alloc[fdfd2bd8633a6659]::collections::btree::map::BTreeMap<_, _, _> as core[c1f1a4ba060b9bfa]::clone::Clone>::clone::clone_subtree::<u64, alloc[fdfd2bd8633a6659]::collections::btree::set_val::SetValZST, alloc[fdfd2bd8633a6659]::alloc::Global>` | `0x5216930` | alloc (rustc-1.95.0-sysroot) _ZN96_$LT$alloc..collections..btree..map..BTreeMap$LT$K$C$V$C (foundation) | equal body |
| `<alloc[fdfd2bd8633a6659]::collections::btree::map::BTreeMap<_, _, _> as core[c1f1a4ba060b9bfa]::clone::Clone>::clone::clone_subtree::<u64, ([u64; 16: usize], [u64; 9: usize]), alloc[fdfd2bd8633a6659]::alloc::Global>` | `0x521c8f0` | <alloc::collections::btree::map::BTreeMap<K, V, A> as core::clone::Clone>::clone::clone_su (foundation) | different body: 1325 bytes built, 1258 in the node |
| `<alloc[fdfd2bd8633a6659]::collections::btree::map::BTreeMap<_, _, _> as core[c1f1a4ba060b9bfa]::clone::Clone>::clone::clone_subtree::<u64, ([u64; 16: usize], [u64; 9: usize]), alloc[fdfd2bd8633a6659]::alloc::Global>` | `0x523b0c0` | <alloc::collections::btree::map::BTreeMap<K, V, A> as core::clone::Clone>::clone::clone_su (foundation) | different body: 1325 bytes built, 1258 in the node |
| `<l1map_ser[a13ccc5db915b0b3]::L1Map<u64, ([u64; 16: usize], [u64; 9: usize])> as serde_core[330067e977964655]::ser::Serialize>::serialize::<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<alloc[fdfd2bd8633a6659]::vec::Vec<u8>>>` | `0x4da93f0` | same compiled body as node115-field-u-sequence-2d57e20 (0x2d57e20), but 1 of 1 callee/data (foundation) | equal body |
| `<l1map_ser[a13ccc5db915b0b3]::L1Map<u64, ([u64; 16: usize], [u64; 9: usize])> as serde_core[330067e977964655]::ser::Serialize>::serialize::<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<alloc[fdfd2bd8633a6659]::vec::Vec<u8>>>` | `0x4da9da0` | same compiled body as node115-field-u-sequence-2d57e20 (0x2d57e20), but 1 of 1 callee/data (foundation) | equal body |
| `<l1map_ser[a13ccc5db915b0b3]::L1Map<u64, ([u64; 16: usize], [u64; 9: usize])> as serde_core[330067e977964655]::ser::Serialize>::serialize::<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<&mut rmp_serde[522a731b89bfa392]::encode::FallibleWriter>>` | `0x4da9300` | same compiled body as node115-field-u-sequence-2d57e20 (0x2d57e20), but 1 of 1 callee/data (foundation) | equal body |
| `<l1map_ser[a13ccc5db915b0b3]::L1Map<u64, ([u64; 16: usize], [u64; 9: usize])> as serde_core[330067e977964655]::ser::Serialize>::serialize::<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<&mut rmp_serde[522a731b89bfa392]::encode::FallibleWriter>>` | `0x4da9e90` | same compiled body as node115-field-u-sequence-2d57e20 (0x2d57e20), but 1 of 1 callee/data (foundation) | equal body |
| `<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<alloc[fdfd2bd8633a6659]::vec::Vec<u8>> as serde_core[330067e977964655]::ser::Serializer>::collect_seq::<&alloc[fdfd2bd8633a6659]::collections::vec_deque::VecDeque<u64>>` | `0x52bd770` | rmp-serde generic over layout stand-in types (_ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Se (foundation) | different body: 512 bytes built, 492 in the node |
| `<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<alloc[fdfd2bd8633a6659]::vec::Vec<u8>> as serde_core[330067e977964655]::ser::Serializer>::collect_seq::<&alloc[fdfd2bd8633a6659]::collections::btree::set::BTreeSet<u64>>` | `0x52921f0` | rmp-serde generic over layout stand-in types (_ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Se (risk) | different body: 1063 bytes built, 589 in the node |
| `<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<&mut rmp_serde[522a731b89bfa392]::encode::FallibleWriter> as serde_core[330067e977964655]::ser::Serializer>::collect_seq::<&alloc[fdfd2bd8633a6659]::collections::vec_deque::VecDeque<u64>>` | `0x52dca90` | rmp-serde generic over layout stand-in types (_ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Se (foundation) | different body: 512 bytes built, 492 in the node |
| `<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<&mut rmp_serde[522a731b89bfa392]::encode::FallibleWriter> as serde_core[330067e977964655]::ser::Serializer>::collect_seq::<&alloc[fdfd2bd8633a6659]::collections::btree::set::BTreeSet<u64>>` | `0x52eef00` | rmp-serde generic over layout stand-in types (_ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Se (foundation) | different body: 1063 bytes built, 589 in the node |
| `<serde_json[902a60171911416f]::ser::Compound<&mut alloc[fdfd2bd8633a6659]::vec::Vec<u8>, serde_json[902a60171911416f]::ser::PrettyFormatter> as serde_core[330067e977964655]::ser::SerializeMap>::serialize_entry::<str, l1map_ser[a13ccc5db915b0b3]::L1Map<u64, ([u64; 16: usize], [u64; 9: usize])>>` | `0x5068580` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, entry strid (foundation) | different body: 352 bytes built, 355 in the node |
| `<serde_json[902a60171911416f]::ser::Compound<&mut alloc[fdfd2bd8633a6659]::vec::Vec<u8>, serde_json[902a60171911416f]::ser::PrettyFormatter> as serde_core[330067e977964655]::ser::SerializeMap>::serialize_entry::<str, l1map_ser[a13ccc5db915b0b3]::L1Map<u64, ([u64; 16: usize], [u64; 9: usize])>>` | `0x5085480` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, entry strid (foundation) | different body: 352 bytes built, 355 in the node |
| `<serde_json[902a60171911416f]::ser::Compound<&mut alloc[fdfd2bd8633a6659]::vec::Vec<u8>, serde_json[902a60171911416f]::ser::PrettyFormatter> as serde_core[330067e977964655]::ser::SerializeMap>::serialize_entry::<str, core[c1f1a4ba060b9bfa]::option::Option<l1map_ser[a13ccc5db915b0b3]::L1Map<u64, ([u64; 16: usize], [u64; 11: usize])>>>` | `0x507bd40` | same compiled body as node115-pretty-entries-465d680 (0x465d680), but 1 of 7 callee/data r (foundation) | different body: 448 bytes built, 453 in the node |
| `<serde_json[902a60171911416f]::ser::Compound<&mut alloc[fdfd2bd8633a6659]::vec::Vec<u8>, serde_json[902a60171911416f]::ser::PrettyFormatter> as serde_core[330067e977964655]::ser::SerializeMap>::serialize_entry::<str, core[c1f1a4ba060b9bfa]::option::Option<l1map_ser[a13ccc5db915b0b3]::L1Map<u64, ([u64; 16: usize], [u64; 11: usize])>>>` | `0x5099f60` | same compiled body as node115-pretty-entries-465d680 (0x465d680), but 1 of 7 callee/data r (foundation) | different body: 448 bytes built, 453 in the node |
| `<serde_json[902a60171911416f]::ser::Compound<&mut alloc[fdfd2bd8633a6659]::vec::Vec<u8>, serde_json[902a60171911416f]::ser::PrettyFormatter> as serde_core[330067e977964655]::ser::SerializeMap>::serialize_entry::<str, alloc[fdfd2bd8633a6659]::collections::vec_deque::VecDeque<u64>>` | `0x506e410` | <serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as  (foundation) | different body: 955 bytes built, 1878 in the node |
| `<serde_json[902a60171911416f]::ser::Compound<&mut alloc[fdfd2bd8633a6659]::vec::Vec<u8>, serde_json[902a60171911416f]::ser::PrettyFormatter> as serde_core[330067e977964655]::ser::SerializeMap>::serialize_entry::<str, alloc[fdfd2bd8633a6659]::collections::btree::set::BTreeSet<u64>>` | `0x50a0510` | serde_json 1.0.154 Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry<str, alloc::co (foundation) | different body: 1460 bytes built, 1313 in the node |
| `<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<alloc[fdfd2bd8633a6659]::vec::Vec<u8>> as serde_core[330067e977964655]::ser::Serializer>::collect_map::<&u64, &([u64; 16: usize], [u64; 11: usize]), l1map_ser[a13ccc5db915b0b3]::IterWrap<u64, ([u64; 16: usize], [u64; 11: usize])>>` | `0x52c2130` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$GT$$u20$as (foundation) | different body: 1359 bytes built, 847 in the node |
| `<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<alloc[fdfd2bd8633a6659]::vec::Vec<u8>> as serde_core[330067e977964655]::ser::Serializer>::collect_map::<&u64, &([u64; 16: usize], [u64; 11: usize]), l1map_ser[a13ccc5db915b0b3]::IterWrap<u64, ([u64; 16: usize], [u64; 11: usize])>>` | `0x52e2f50` | rmp-serde (1.3.0) _ZN102_$LT$$RF$mut$u20$rmp_serde..encode..Serializer$LT$W$C$C$GT$$u20$as (foundation) | different body: 1359 bytes built, 847 in the node |
| `<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<&mut rmp_serde[522a731b89bfa392]::encode::FallibleWriter> as serde_core[330067e977964655]::ser::Serializer>::collect_map::<&u64, &([u64; 16: usize], [u64; 11: usize]), l1map_ser[a13ccc5db915b0b3]::IterWrap<u64, ([u64; 16: usize], [u64; 11: usize])>>` | `0x527c5c0` | rmp-serde 1.3.0 generic over stand-in types: <&mut rmp_serde::encode::Serializer<W,C> as s (foundation) | different body: 2794 bytes built, 1700 in the node |
| `<&mut rmp_serde[522a731b89bfa392]::encode::Serializer<&mut rmp_serde[522a731b89bfa392]::encode::FallibleWriter> as serde_core[330067e977964655]::ser::Serializer>::collect_map::<&u64, &([u64; 16: usize], [u64; 11: usize]), l1map_ser[a13ccc5db915b0b3]::IterWrap<u64, ([u64; 16: usize], [u64; 11: usize])>>` | `0x52b03f0` | rmp-serde 1.3.0 generic over stand-in types: <&mut rmp_serde::encode::Serializer<W,C> as s (foundation) | different body: 2794 bytes built, 1700 in the node |
| `<alloc[fdfd2bd8633a6659]::raw_vec::RawVecInner>::finish_grow` | `0x5963650` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$11finish_grow17h35abe1 (foundation) | equal body |
| `core[c1f1a4ba060b9bfa]::option::unwrap_failed` | `0x1680c10` | rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed (foundation) | equal body |
| `core[c1f1a4ba060b9bfa]::panicking::panic_in_cleanup` | `0x1680cab` | rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup (foundation) | equal body |
| `core[c1f1a4ba060b9bfa]::panicking::panic_const::panic_const_add_overflow` | `0x1681da0` | rustc 1.95.0 _RNvNtNtCsgEmfK2I1SDS_4core3num14overflow_panic3add (foundation) | equal body |
| `<alloc[fdfd2bd8633a6659]::collections::vec_deque::VecDeque<(u64, ([u64; 16: usize], [u64; 9: usize]))> as core[c1f1a4ba060b9bfa]::clone::Clone>::clone` | `0x58473f0` | <alloc::collections::vec_deque::VecDeque<T,A> as core::clone::Clone>::clone (0x58473f0) (foundation) | different body: 1576 bytes built, 1213 in the node |
| `<alloc[fdfd2bd8633a6659]::collections::vec_deque::VecDeque<(u64, ([u64; 16: usize], [u64; 9: usize]))> as core[c1f1a4ba060b9bfa]::clone::Clone>::clone` | `0x584c4c0` | <alloc::collections::vec_deque::VecDeque<T,A> as core::clone::Clone>::clone (0x584c4c0) (foundation) | different body: 1576 bytes built, 1213 in the node |
| `<alloc[fdfd2bd8633a6659]::collections::vec_deque::VecDeque<u64> as core[c1f1a4ba060b9bfa]::clone::Clone>::clone` | `0x583a050` | rustc 1.95.0 <alloc::collections::vec_deque::VecDeque<T,A> as core::clone::Clone>::clone (foundation) | equal body |
| `<alloc[fdfd2bd8633a6659]::collections::btree::map::BTreeMap<u64, alloc[fdfd2bd8633a6659]::collections::btree::set_val::SetValZST> as core[c1f1a4ba060b9bfa]::ops::drop::Drop>::drop` | `0x5242f10` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layout-equival (foundation) | same length, 14 fixed bytes differ |
| `<book_ser[6a0b589655da24c9]::Wire<book_ser[6a0b589655da24c9]::Called<l1map_ser_bin[3804e5e2adfe1543]::Perp>> as core[c1f1a4ba060b9bfa]::convert::From<book_ser[6a0b589655da24c9]::User<book_ser[6a0b589655da24c9]::Called<l1map_ser_bin[3804e5e2adfe1543]::Perp>>>>::from` | `0x58c27a0` | same compiled body as node115-residual-book-user-3877640 (0x3877640), but 2 of 6 callee/da (orderbook) | different body: 180 bytes built, 368 in the node |
| `<book_ser[6a0b589655da24c9]::Wire<book_ser[6a0b589655da24c9]::Called<l1map_ser_bin[3804e5e2adfe1543]::Perp>> as core[c1f1a4ba060b9bfa]::convert::From<book_ser[6a0b589655da24c9]::User<book_ser[6a0b589655da24c9]::Called<l1map_ser_bin[3804e5e2adfe1543]::Perp>>>>::from` | `0x58c2910` | same compiled body as node115-residual-book-user-3877640 (0x3877640), but 2 of 6 callee/da (orderbook) | different body: 180 bytes built, 368 in the node |
| `<serde_json[902a60171911416f]::ser::Compound<&mut alloc[fdfd2bd8633a6659]::vec::Vec<u8>, serde_json[902a60171911416f]::ser::PrettyFormatter> as serde_core[330067e977964655]::ser::SerializeStruct>::end` | `0x59d7890` | serde_json (1.0.154) _ZN91_$LT$serde_json..ser..Compound$LT$W$C$F$GT$$u20$as$u20$serde_cor (foundation) | equal body |
| `_Unwind_Resume` | `0x63f0a50` | - | static or table |
| `serde_json::error::Error::syntax` | `0x5c54800` | serde_json (1.0.120,1.0.140) _ZN10serde_json5error5Error6syntax17h6c2b17b422dd79f9E (foundation) | equal body |
| `_rjem_sdallocx` | `0x635de30` | tikv-jemalloc-sys (0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7) _rjem_sdallocx (foundation) | not compiled by this harness |

"different body" and "not compiled by this harness" mean that the callee is tied to the node only by its place in the caller.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and the locked crates present:

```sh
python3 -B research/work-items/RE-006-i3915-book-user-state-encoders/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
