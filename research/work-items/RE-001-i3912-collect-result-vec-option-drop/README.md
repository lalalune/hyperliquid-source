# RE-001-i3912-collect-result-vec-option-drop

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only;
the captured binary was never run. Issue #3912 (found on the action-wire part list p03; the code is rayon code, see Owner).

## Result (check.log)

| Target | Function | Bytes | Outside relocations | CFI | LSDA |
|---|---|---:|---:|---|---|
| 0x37bda40..0x37bdb8f | rayon 1.10.0 `<CollectResult<T> as Drop>::drop`, T = `Vec<Option<E>>` | 335 | 303/303, 8 fields | 16/16 rows | 36 bytes raw-equal |

305 of 335 bytes are raw-equal; the other 30 lie inside the 8 relocation fields. **Matches outside relocations**; 1 new window.

## Observations
- The body loads `start` (+0) and `initialized_len` (+0x10) of a rayon `CollectResult`, walks 0x18-byte `Vec` elements, skips
  0x70-byte items whose u16 tag is 0x1a2 (the `None` niche), calls 0x3d8d370 for the rest and frees each buffer with sdallocx.
  Its unwind path calls 0x36cf2f0, the registered `drop_in_place::<Vec<Option<E>>>` (RE-009-i3923-rayon-collect-reduce-vec-115).
- 0x36d3e10 (the slice drop registered by RE-001-i3917-error-row-slice-drop) is the same loop taking ptr and len in registers;
  this function is the rayon `Drop for CollectResult` with that slice drop inlined.
- 11 direct call sites in #115 (rayon join_context closures, collect_with_consumer, pair-offset entries; callers.py, offline.log).

## Build
`rayon/` is an unchanged copy of the RE-009-i3923-rayon-collect-reduce-vec-115 stand-in crate (rayon 1.10.0, rayon-core 1.12.1,
tikv-jemallocator 0.6.0, rustc 1.95.0, opt-level 3, overflow checks, 16 codegen units, ThinLTO, staticlib). `check.py` is the
checker of that packet with only the target list changed (and without `--offline`, so cargo may fetch the locked registry crates).
The element type E is a layout stand-in (repr(u16) 418-variant tag, 0x70 bytes, out-of-line drop); the real type is not
established, and callee 0x3d8d370 is not claimed.

## Owner
Component foundation, dependency vendored-crates (rayon code over a first-party element type), as for the reduce window of
RE-009-i3923-rayon-collect-reduce-vec-115.

## Reproduce
`python3 -B research/work-items/RE-001-i3912-collect-result-vec-option-drop/check.py`, compared with check.log by diff
(offline.log). `tests/test_i3912_collect_result_vec_option_drop.py` checks the stored body against #115 without a build.
