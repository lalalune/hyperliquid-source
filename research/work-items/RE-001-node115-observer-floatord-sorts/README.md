# RE-001 · Stable sorts of the observer samples (FloatOrd key)

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis and an offline Rust
rebuild. No captured binary is executed.

## Observation

The shared observer at `0x1547530` sorts its `f64` samples before taking percentiles
([RE-001-node115-foundation-observer](../RE-001-node115-foundation-observer/README.md)). Its stable sort chain
(`driftsort_main` 0x152dc10, already registered) calls `drift::sort` and `quicksort`. Those, and three of their
helpers, had no comparison window. That packet rebuilt them at 1,887, 1,791 and 198 bytes, against 1,856, 1,839
and 215 bytes in #115.

In #115 the comparison loads both samples as doubles and builds both keys at once in SSE registers
(`orps` with the sign mask at 0x4559c0, `pcmpgtd` on the high words, an `andnps`/`orps` select), then compares
the keys unsigned. A key computed from the integer bits inside the closure (`order_key` in
`src/node115-base/src/bucket_guard/observer.rs`) gives integer loads and `cmovns` instead.

## Inference

The sort key is `float_ord::FloatOrd<f64>` (crate float-ord 0.3.2; `convert` gives `u | 1<<63` when the sign
bit is clear, else `!u`). The closure is `|&value| FloatOrd(value)` in both `sort_by_key` calls. The order is the
same as with `order_key`; only the generated code differs. With that one change
([harness/stats/src/observer.rs](harness/stats/src/observer.rs) is otherwise a copy of the src file), a plain
cargo build (opt-level 3, ThinLTO, codegen-units 16, overflow checks, jemalloc) gives bodies of node length in
the post-ThinLTO objects of the stats crate.

## Result

[match.py](match.py) compares every compiled `core::slice::sort` body with each uncompared .text FDE of equal
length. Each relocation field is resolved against #115 memory. Its value is checked and never copied into the
body. A window is kept when every byte outside the relocation fields is equal, no data, import or allocator
reference is contradicted, and every direct callee field leads to an FDE start. A callee whose bytes differ from
the compiled callee drops the window. The counts are in [windows.json](windows.json) and [offline.log](offline.log).

| start | bytes | function |
|---|---:|---|
| 0x14f1380, 0x14f2210 | 1,856 each | core::slice::sort::stable::drift::sort |
| 0x14d67e0, 0x14d9ab0 | 1,839 each | core::slice::sort::stable::quicksort::quicksort |
| 0x14c72d0 | 886 | core::slice::sort::shared::smallsort::small_sort_general_with_scratch |
| 0x14c5f40 | 372 | core::slice::sort::shared::smallsort::sort4_stable |
| 0x14c71f0 | 215 | core::slice::sort::shared::smallsort::insertion_sort_shift_left |

Each drift and quicksort pair is two copies in #115 (two closures, one per percentile path). The harness gives
one body for both copies; the callees of each copy are checked on their own. The windows are core library code,
so they carry `component: foundation` and `dependency: rust-core`, like the other sort helpers of the observer.

Limits: this does not prove that the node source uses the float-ord crate. It shows that the FloatOrd key
reproduces these bodies and the integer key does not. Neither linked-image equality nor a gate is claimed.

## Replay

```sh
p=research/work-items/RE-001-node115-observer-floatord-sorts
(cd $p && sha256sum -c MANIFEST.sha256)
$p/build.sh "$PWD/work/floatord"
(cd $p && python3 match.py "$OLDPWD/work/floatord/objects")
python3 tests/test_observer_floatord_sorts_115.py
```

The build runs offline with Rust 1.95.0; float-ord 0.3.2 and tikv-jemallocator 0.6.0 come from the cargo cache.
