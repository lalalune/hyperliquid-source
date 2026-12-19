# RE-002 #11390 · rayon-core StackJob drop glue in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Credit: dependency `vendored-crates` (rayon-core 1.12.1 type layout), component `foundation` (research allocation, as its callers).

## Result

9 complete FDEs, 1,666 bytes, match compiled `core::ptr::drop_in_place<rayon_core::job::StackJob<L, F, R>>`
bodies outside their relocation fields (relocation-qualified); 1,554 bytes are raw-equal. 4 compiled shapes.
All 9 extents were unregistered; overlaps.py prints nothing ([offline.log](offline.log)).

| Shape (body sha256) | Size | Node copies | What the body does |
|---|---:|---|---|
| 60fc9ee0 | 192 | 0x29e93f0 0x3f339e0 0x4f31380 | `Option<F>` niche at +8; two owning slice drains reset to (dangling 8, 0) at +0x30 and +0x80; result tag byte at +0xb0, `Panic(Box<dyn Any + Send>)` at +0xb8 |
| d4590c76 | 160 | 0x3cee7b0 0x5621ea0 0x5a3cb60 | one side of the same join (one drain) |
| ee416b84 | 138 | 0x4f34df0 | closure without drop; result tag byte at +0x10, panic box at +0x18 |
| 7f6c6586 | 236 | 0x4f35c20 0x5a574d0 | result first: `JobResult<Option<(String, String)>>` behind the capacity niche of the first String |

## Observations

- The callers of six windows are registered rayon-core `in_worker_cold` / `LocalKey::with` windows of
  RE-002-node115-deps-wave-join-owners; the drop sits on their unwind path. The callers of 0x3cee7b0, 0x5621ea0 and
  0x5a3cb60 (call sites 0x3b8af01, 0x544bc84, 0x59df921) are not registered yet (offline.log).
- The census of that packet excluded these bodies on purpose: its owner rule gives nothing to symbols that name the probe crate.
  Here the same matcher and gates run unchanged ([census.py](census.py) imports RE-002-node115-deps-wave-join/census.py); only the
  owner rule differs, and it accepts only `core::ptr::drop_in_place` of `rayon_core::job::` types.
- The probe ([src/main.rs](src/main.rs)) is RE-002-node115-deps-wave-join-owners/src/main.rs plus a producer `Zipped<T>`
  (a borrowed slice, then an owning drain: the shape of a zip of a slice producer with a vector drain producer) forked with
  consumers of 0 to 6 words, and pool installs returning `(Option<String>, String)`, `(String, String)` and `Option<(String, String)>`.
  The shapes were read from the node bodies first (drain offsets, niche word, tag offset), then built.

## Limits

- L, F and R are stand-ins. A match fixes layout, niche and drop shape. It does not name the node closure, the producer or the
  result type, and the labels say so. One body can serve both latch kinds (`SpinLatch` and `LatchRef<LockLatch>` have no drop glue);
  for example 0x4f35c20 is called from an `in_worker_cold` window and matches a body compiled for `in_worker_cross`.
- Relocation fields (the GOT call to the deallocator, `_Unwind_Resume`) are masked. `relocations` in census.json are the
  compiled fields; their #115 destinations are not checked against a callee.
- One build pair was compared (two identical builds, offline.log). No component gate changes.
  rayon-core is MIT OR Apache-2.0; the probe and scripts are MIT.

## Replay

Linux x86-64, Python 3.12, rustc and cargo 1.95.0, vendored crates under `src/net-utils/vendor`. No captured code runs.

```sh
export PYTHONDONTWRITEBYTECODE=1
bash research/work-items/RE-002-node115-deps-wave-join-jobdrops/build.sh work/jd1
bash research/work-items/RE-002-node115-deps-wave-join-jobdrops/build.sh work/jd2
python3 research/work-items/RE-002-node115-deps-wave-join-jobdrops/census.py --write work/jd1 work/jd2
python3 research/work-items/RE-002-node115-deps-wave-join-jobdrops/census.py
python3 tools/run_tests.py --only tests/test_deps_wave_join_jobdrops_115.py
```
