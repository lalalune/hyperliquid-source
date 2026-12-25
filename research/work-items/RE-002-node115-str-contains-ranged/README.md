# RE-002: core str::contains for literal needles at node #115 0x1531e30

- Target: `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
  (read as data, never executed).
- Window: `0x1531e30..0x15322d2` (1,186 bytes), one complete `.eh_frame` FDE that had no comparison window.
- Code: `<&str as core::str::pattern::Pattern>::is_contained_in` (rustc 1.95.0 core, generic code instantiated
  in a caller crate). Registered as component `foundation`, dependency `rust-core` (it is sysroot code, not
  first-party credit). Its two callers are base code: `0x153501e` in `0x1534ff0` and `0x15360e5` in the shell
  runner `0x1535fd0`.

## Observations (offline.log)

- The harness build has the same length, and all 1,138 bytes outside the 12 relocation fields are equal (1,152 raw
  equal). CFI, CIE, personality and LSDA are equal.
- Every relocation field is resolved from #115 and checked: `StrSearcher::new` (`0x167ff90`, through the GOT),
  `StrSearcher::next_match` (`0x15322e0`), the `simd_contains` closure (`0x15399f0`, six call sites),
  `panic_bounds_check` (`0x1680cbf`), `bcmp` (import) and the bounds-check Location
  `library/core/src/str/pattern.rs:1811:73`. The four callee bodies the harness compiles are equal to those
  #115 functions outside their own fields. Their windows are already registered elsewhere; this packet does not
  change them.
- The two #115 call sites pass literal needles of 26 bytes (`"--restart-style LoopParent"`) and 4 bytes (`"2>&1"`).
- check.py rejects 14 controls (one-bit changes outside the fields, a changed Location line and exchanged callees).
- Negative control: the same source with `-Ccodegen-units=16` gives only 2,105- and 2,132-byte bodies.

## Inference

The #115 body has no arm for an empty needle, a one-byte needle or a needle longer than 32 bytes. We infer that
interprocedural constant propagation narrowed the needle length to the range of the literal callers (4 to 26 bytes).
The harness therefore calls it only with those two literals. A `split(&str).collect()` user in the same codegen
unit keeps `StrSearcher::next_match` out of line, as in #115. The harness functions are build devices, not
recovered code, and their names are not node names.

## Reproduce

    p=research/work-items/RE-002-node115-str-contains-ranged
    python3 -B $p/check.py                      replay body.bin and records.json against the target
    python3 -B $p/check.py --build NEW_DIR      clean cargo build of harness/, must equal the stored result (about 1 min)
    python3 -B $p/check.py --control NEW_DIR    codegen-units 16 control, must not reproduce the window
    python3 tools/run_tests.py --only tests/test_str_contains_ranged_115.py

The bodies are unlinked. Relocation destinations are read from #115 and checked, not placed.
