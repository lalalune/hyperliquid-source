# RE-027 i3924: central cancel-batch result collector 0x231d1c0 (1 window, 287 B, partial: 3 unproven destinations)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **action-dispatch**. Static analysis only; the node binary was never run.

## Result

`crate/` (MIT; crate `collect`, rustc 1.95.0, opt-level 3, overflow checks, thin LTO, **8 codegen units**, jemalloc ABI
shim of RE-002-node115-deps-wave-join) rebuilds the `Vec<Option<Error>>` `SpecFromIterNested::from_iter` instance. The node
FDE 0x231d1c0..0x231d2df (287 B) equals it outside its 8 relocation fields (`offline.log`: raw output of `verify.py
--write`, two `--build` runs and a build with an empty `CARGO_HOME`). The fold callee 0x2704e50 (531 B) is proven
by complete body. These destinations are unproven: jemalloc malloc (GOT 0x64df480) and sdallocx (GOT 0x64df4a0), and the
`Vec<Option<Error>>` drop 0x22fc7f0. The drop is registered elsewhere, but its rebuilt body differs because the error
type here is only a stand-in.

```rust
rows.into_iter()
    .map(|Row(asset, id)| {
        let res = collection::item(s, kind, &(k, &asset, &id, &flag));
        match res { Ok(()) => None, Err(e) => Some(e) }
    })
    .collect()     // Vec<Option<Error>>: 112-byte, 16-aligned rows from 32-byte Row
```

## Observations

- Callers are the central numeric and client cancel batches 0x2c2c470 and 0x2c2f7d0 (RE-010-node115-cancel-batches).
  The recording and timed copies 0x5b31ea0 and 0x5b320d0 (281 B, RE-006-i3915-client-batch-collect) have the same
  semantics.
- The central and recording copies differ only in the allocation size. The central copy computes `n = (end-ptr)>>5`
  and `n*0x70` **before** the `0x2492492492492480` capacity check, and its overflow path passes that size to
  `handle_error`. The recording copy sinks both after the check. This is not a source difference. In the
  pre-codegen IR, the `handle_error` size phi has an `undef` input on the overflow edge in the recording form.
- A byte scan over node `.text` puts every collector of this shape at 0x231xxxx and 0x236xxxx, plus 0x474d6a4, in the early
  form (12 sites). The late form has 20 sites: 16 at 0x5b2e9ae..0x5b32361, plus 0x15331ce, 0x15332de, 0x176ef14
  and 0x5bbebde. So the form belongs to the crate or codegen unit, not to the call site.

## Build devices (diagnosis only; not part of offline.log)

- `RUSTC_BOOTSTRAP=1 -Zprint-mono-items` was used only for diagnosis. The early form appears exactly when rustc
  places the collector in the same codegen unit as the non-`#[inline]` `alloc::raw_vec::RawVecInner::try_allocate_in`.
  It also needs `IntoIter<Row>::fold` and the caller `end::finish` in other units, so that the fold stays a 531-B call
  and the collector is not inlined.
- Instances of upstream generics are named after their upstream module (`alloc::vec`, `alloc::raw_vec`,
  `alloc::vec::into_iter`). The two only share a unit after codegen-unit merging. `unit!` fillers (150 statements in
  each local module) and five extra `IntoIter<T>::fold` instances stand in for the bulk of the node's crate. They give
  the merge the needed order. They are never compared and carry no credit. Of 80 cargo configurations (filler length
  150/600, 0/2/5/10 extra folds, 3 to 16 units), 5 rebuild 287 B. This packet uses 150/5/8. The other 75 give 281 B
  (the recording form), 266, 300 or 319 B.
- The fold matches 0x2704e50 only when the per-item result is bound before matching it as an optional error, as in
  RE-006. With `.err()` the fold differs.

## Reproduce

```sh
python3 research/work-items/RE-027-i3924-central-cancel-collector/verify.py --build
python3 -m unittest tests.test_i3924_central_cancel_collector_115
```
