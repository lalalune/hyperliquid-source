# RE-002 part vendored-crates-13: alloc::boxed::box_new_uninit

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read only; never executed.
- Issue: #11389 (part vendored-crates-p13).
- Result: 3 complete FDEs that had no window (132 bytes, 108 raw-equal, 1 compiled shapes), all relocation-qualified, owner `alloc` (rustc 1.95.0 std, dependency `rust-std`).

## What the three windows are

`0x2b7b820`, `0x37be1f0` and `0x543bf40` are 44-byte copies of `alloc::boxed::box_new_uninit`, the
out-of-line allocation helper rustc 1.95 emits for `Box::new` and `vec![x]`. It takes a `Layout` as
(align, size), calls `_rjem_malloc(size)` and calls `handle_alloc_error` on null. There is no
jemalloc alignment test: every caller passes a constant layout (for example `edi=1, esi=0x14` at
`0x2c411a4`, after which the caller stores `cap=1, len=1` as `vec![h160]` does), so LLVM folds the test away.

Observations (offline.log):
- The harness (`src/main.rs`) puts `Box::new` / `vec![x]` behind a `#[cold]` call, so rustc keeps
  `box_new_uninit` out of line. Two independent builds give the same body, found in the
  codegen-units 1 build.
- Only the two 4-byte GOTPCREL call fields differ (36 of 44 bytes raw-equal per window).
  In the harness object they name `_rjem_malloc` and `alloc::alloc::handle_alloc_error`.
  In #115 the same two calls read GOT slots `0x64df480` and `0x64df490`, whose `R_X86_64_RELATIVE`
  addends are `0x6355830` and `0x141e251`; these are registered as `_rjem_malloc` and
  `alloc::alloc::handle_alloc_error`.

Inference: the owner of the three copies is the std `alloc` crate, instantiated in three modules of the node.
Unknown: the exact cold call sites in the node that kept each copy out of line. The harness only
reproduces the helper body.

## Reproduction

```sh
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-box-new-uninit/census.py
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-box-new-uninit/census.py --build OUT
python3 -B research/work-items/RE-002-node115-part-vendored-crates-13-box-new-uninit/census.py --write OUT1 OUT2
python3 tools/run_tests.py --only tests/test_part_vendored_crates_13_box_new_uninit_115.py
```

The first command verifies the stored records against the capture. `census.py` is the rayon packet census
plus one rule: a non-generic v0 symbol of a sysroot crate (`_RNvNt...Cs..._5alloc...`) is owned by that
crate. Harness symbols still earn nothing.
