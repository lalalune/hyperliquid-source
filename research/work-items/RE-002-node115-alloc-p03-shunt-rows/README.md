# RE-002-node115-alloc-p03-shunt-rows: Vec<(String, L1Map<String, String>)> shunt collect 0x2354d60

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Status: **1 window / 732 B matches #115 outside its relocation fields** (690 bytes raw-equal; 11 relocation fields:
7 direct calls, 4 GOT calls). Newly registered (rust-alloc-p02's list, claimed in the module notes). Tagged
component foundation, dependency rust-alloc (library/alloc code). No gate is flipped.

## What was compiled

rows.rs (MIT) with build.sh, the recipe of RE-012-info-borrow-lend-rows-115 (Rust 1.95.0, locked jemalloc harness,
rlib at 16 units, ThinLTO staticlib at 5 units). collect_rows maps a slice through a closure returning
Result<(String, L1Map<String, String>), E> and collects into Result<Vec<_>, E>. The window is the post-ThinLTO
<Vec<T> as SpecFromIter<T, GenericShunt<Map<I, F>, Result<Infallible, E>>>>::from_iter.

## Observations (verify.py, same_size.py; raw output in offline.log)

- The 732-byte body equals the complete node FDE 0x2354d60..0x235503c outside its relocation fields; two clean
  builds give identical objects.
- Referents: Map::try_fold 0x294dba0 (twice), RawVecInner::reserve::do_reserve_and_handle 0x231e050,
  drop_in_place<(String, L1Map<String, String>)> 0x23149d0 (twice), drop_in_place<Vec<(String, L1Map<..>)>> 0x22fd260,
  _Unwind_Resume 0x63f0a50; GOT _rjem_malloc 0x64df480, handle_error 0x64df498, panic_in_cleanup 0x64df4c0 (twice).
- The element drop (138 B), the Vec drop (172 B) and reserve (142 B) of this build also equal the node bodies at
  0x23149d0, 0x22fd260 and 0x231e050 outside relocations (already registered; not credited here).
- Negative control (build.sh "changed": element (String, L1Map<String, u64>)): the from_iter body bytes are the same,
  but its element drop is another function and no 138-byte body equal to 0x23149d0 is produced; verify.py rejects
  the build on that referent. So the from_iter body itself fixes the 56-byte element and the shunt layout; the value
  type String rests on the element-drop callee.
- Only caller: 0x2784d06 in the registered exchange window 0x2784cd0 (Result::from_iter, CGU 1 of
  RE-010-i3919-exchange-from-iter-and-clone-wave2). The CGU 2 caller 0x50f91b0 calls 0x5b70fb0 (820 B, rust-alloc-p05's
  list), which is not equal to this build.

## Inferences

- The node collects Result<Vec<(String, L1Map<String, String>)>, E> from a mapped iterator whose try_fold (0x294dba0) is
  out of line; the rows are probably named string maps. Library code, so dependency rust-alloc.

## Unknowns

The mapped iterator, the closure and E (only their layout effect is fixed: a 16-byte inner iterator with the residual
pointer at +0x10), and who builds the rows.

## Reproduce

    bash research/work-items/RE-002-node115-alloc-p03-shunt-rows/build.sh BUILD
    python3 research/work-items/RE-002-node115-alloc-p03-shunt-rows/verify.py --objects BUILD/rows
    python3 research/work-items/RE-002-node115-alloc-p03-shunt-rows/verify.py --objects BUILD/changed    (expected FAIL, negative control)
    python3 research/work-items/RE-002-node115-alloc-p03-shunt-rows/verify.py --check                    (no build; committed body vs node)
    python3 tools/run_tests.py --only tests/test_i11390_p03_shunt_rows_115.py
