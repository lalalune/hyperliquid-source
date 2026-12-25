# RE-028 i3924: direct batch handler collector 0x231cae0 (1 window, 328 B, partial: 3 unproven destinations)

Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
Issue #3924. Component **action-dispatch**. Static analysis only; the node binary was never run.

## Result

`crate/` (MIT; crate `batch`, rustc 1.95.0, opt-level 3, overflow checks, thin LTO, **7 codegen units**, jemalloc ABI
shim of RE-002-node115-deps-wave-join) is the direct copy of the batch handler source from
RE-010-node115-batch-and-link-handlers (`batch.rs` and `types.rs`). Only the allocator shim, codegen-unit fillers and
`main` are changed. The node FDE 0x231cae0..0x231cc28 (328 B) equals the rebuilt `Vec<Result<(), Error>>`
`SpecFromIterNested::from_iter` outside its 8 relocation fields (`offline.log`: raw output of `verify.py --write`, then
two `--build` runs, the second with an empty `CARGO_HOME`). The fold 0x2702b60 (441 B, registered by
RE-010-node115-batch-and-link-handlers) is proven as a callee by its complete body. These destinations are unproven: the
jemalloc malloc (GOT 0x64df480) and sdallocx (GOT 0x64df4a0) calls, and the result-vector drop 0x22fc7f0. That drop is
the same function the cancel collectors call (RE-027-i3924-central-cancel-collector).

```rust
rows.into_iter().map(|Row { head, body }| row(s, *u, head, body, flag)).collect()   // 80-byte rows -> 112-byte results
```

## Observations

- RE-010-node115-batch-and-link-handlers left this function open: its source gave 322 B, the form of the timed and
  recording copies 0x5b30980 and 0x5b2fbd0. The central copy computes `n = (end-ptr)>>4` and the size `n*0x99999999999999b0`
  **before** the `0x5b6db6db6db6db40` capacity check, and finishes `n/5` (`imul 0xcccccccccccccccd`) after allocation.
  The recording form sinks both after the check. The source is the same in both.
- This is the codegen-unit effect described in RE-027-i3924-central-cancel-collector. The early form appears when the
  collector shares a codegen unit with `RawVecInner::try_allocate_in`, while the fold and caller sit in other units.

## Build devices (not part of offline.log)

- `unit!` fillers (150 statements in each local module) and five extra `IntoIter<T>::fold` instances in `mod extra`
  stand in for the bulk of the node's crate. They are never compared and carry no credit.
- Of 88 cargo configurations (filler 150/600, 0/2/5/10 extra folds, 2 to 16 units), only 150/5/7 gives 328 B. 35 give
  the 322-B recording form, and the rest inline the fold or the collector (281 to 305 B, 667/668 B).

## Reproduce

```sh
python3 research/work-items/RE-028-i3924-direct-batch-collector/verify.py --build
python3 -m unittest tests.test_i3924_direct_batch_collector_115
```
