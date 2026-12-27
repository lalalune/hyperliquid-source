# RE-007 node #115: checks before the netting of child vault positions

- Component: dex-registry (lead; the function contains a panic location of `l1/src/dex_registry/clearinghouses.rs`). Issue: #3920.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Virtual addresses, exclusive ends.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for all names.
- Static comparison only. Neither the node nor the harness is run. No gate is requested.

**Result.** `0x273f660`..`0x273fd18` (1,720 bytes) equals the function that rustc 1.95.0 emits for the harness in this packet: equal length, no
differing byte outside the 19 relocation fields, equal unwind program and exception table. The source is independent code. Every field is bound;
the stored body keeps its empty fields.

## What the function does

It is arm 13 of the vault dispatch ([RE-010-node115-vault-dispatch](../RE-010-node115-vault-dispatch/README.md)); the step it calls is described in
[RE-010-node115-child-netting](../RE-010-node115-child-netting/README.md).

1. The action has two ordered sets: child accounts at `+0x00` and 32-bit asset ids at `+0x18`. More than 10,000 asset ids give error 344 (`0x158`).
2. Each id is resolved (`0x46aac00`) in ascending order. An error of the lookup is returned unchanged; a spot asset gives error 372 (`0x174`).
3. The asset number divided by 10,000 is the DEX. Its state is looked up (`clearinghouses.rs:11:29`, error 342 when missing). If the optional field at
   `+0x378` of that state is present, the reply is error 101 (`0x65`) with the asset number.
4. The 64-bit asset numbers are collected in an ordered set.
5. Only now the number of children is checked against the same limit; then the child set is cloned.
6. `0x2bde720` takes the exchange, the user and both sets. The reply is variant 14 on success and variant 15 with the error otherwise.

## What the code shows about the source (inference)

- Error 101 has a `usize` payload: the asset number is stored next to the tag.
- Errors 344 and 372 have no payload. The words stored beside them are the `Ok` values of inlined `Result` helpers (the set reference and the asset
  number). So the limit check, the perp check and the DEX check are helper functions that return `Result`.
- The limit check is generic: both sets use it, and it is not merged with the later length test of the iterator before link time.

## Operands

The library locations and texts are compared by content. The first-party location is only checked to be first-party; the harness has its own line.
Compiled callees marked "different body" are stand-ins and are tied to the node only by their place in this function: the asset lookup and the netting
step. The set functions and the error drop function are equal to the node's.

<!-- referents -->
| Compiled symbol | #115 address | Registered there as | Compiled body |
| --- | --- | --- | --- |
| `_RINvNvXs0_NtNtNtCslNYArtu3iFV_5alloc11collections5btree3mapINtB8_8BTreeMappppENtNtCsgEmfK2I1SDS_4core5clone5C` | `0x245e760` | node115-coll-w12-245e760 alloc (rustc-1.95.0-sysroot) _ZN96_$LT$alloc..collections..btree..map..BTreeMap$LT$K$ | equal body |
| `_RNvCslVYVYqTCZjK_27node115_child_netting_entry3net` | `0x2bde720` | not registered | different body: 246 bytes built, 2794 in the node |
| `_RNvMs6_NtNtNtNtCslNYArtu3iFV_5alloc11collections5btree3map5entryINtB5_11VacantEntryjNtNtB9_7set_val9SetValZST` | `0x26dbd40` | node115-coll-w12-26dbd40 alloc (rustc-1.95.0-sysroot) _ZN5alloc11collections5btree3map5entry28VacantEntry$LT$K | equal body |
| `_RNvMsz_NtNtNtCslNYArtu3iFV_5alloc11collections5btree3mapINtB5_8IntoIterjNtNtB7_7set_val9SetValZSTE10dying_nex` | `0x2444c50` | node115-w20-sysroot-mono-2444c50 rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed` | `0x1680c10` | node115-std-1680c10 rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core6result13unwrap_failed` | `0x1680c30` | node115-std-1680c30 rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core6result13unwrap_failed | equal body |
| `_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup` | `0x1680cab` | node115-std-1680cab rustc 1.95.0 _RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup | equal body |
| `_RNvXNtNtNtCslNYArtu3iFV_5alloc11collections5btree3mapINtB2_8BTreeMapjNtNtB4_7set_val9SetValZSTENtNtNtCsgEmfK2` | `0x2476150` | node115-coll-w12-2476150 alloc (rustc-1.95.0-sysroot) _ZN99_$LT$alloc..collections..btree..map..BTreeMap$LT$K$ | equal body |
| `_Unwind_Resume` | `0x63f0a50` | not registered | static or table |
| `_ZN3ext7resolve` | `0x46aac00` | node115-fp-i3908-b19-assets-46aac00 resolve::asset (RE-004 i3908-b19 reconstruction; lead l1/src/spot_meta.rs) | different body: 74 bytes built, 558 in the node |
| `_ZN4core3ptr32drop_in_place$LT$errm..Error$GT$.llvm.4298706722808570485` | `0x44e0810` | node115-fp-action-dispatch-error-drop-copy-error_drop-c44e0810-44e0810 Action wire error_drop error drop copy  | equal body |
<!-- end -->

## Harness and build devices

`errm` is the layout stand-in of the shared error (112 bytes, 418 variants), `ext` holds the DEX list and the asset lookup, `jem` the allocator symbols.
Two things are chosen so that rustc groups the code as in the node; they are no claim about the node:

- `weigh.rs` and `keep.rs` only add code. With them the four codegen units are: this function; the B-tree nodes; the map functions with the
  iterator start (`LazyLeafRange::init_front`); the map entry functions. The third unit gives the order and the copied tail of the tree descent, the
  fourth lets `BTreeMap::insert` be inlined here while `VacantEntry::insert_entry` stays a call.
- `company` and `all` are other users of the set functions, so that these stay functions.

With `init_front` in a unit of its own the build has 1,688 bytes, and with the entry functions in the unit of the map functions 1,590.

## Reproduce

```sh
python3 -B research/work-items/RE-007-node115-child-netting-entry/verify.py --rebuild --controls
```

`verify.py` alone replays the stored body. [offline.log](offline.log) is the output of the command above.
