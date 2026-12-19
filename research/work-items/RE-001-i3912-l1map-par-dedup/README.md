# RE-001 · #3912: Vec::dedup_by of the L1Map parallel collect at 0x3c6dc40

Issue #3912 (found on the action-wire-p03 part list; the code belongs to `foundation`). Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was
not run.

## Result

The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks) compiles `Vec::dedup_by` to a body that
equals #115 at 0x3d9b730..0x3d9b8d0 in all 416 bytes. It has no relocation fields, so it is raw-equal in full.
The census over every FDE of 416 bytes finds only this address. 1 newly registered window, 416 B, component
`foundation`, dependency tag `rust-alloc` (an alloc generic instantiated for a first-party closure).
`offline.log` holds the commands and their output.

## Observations (from the #115 code)

- 0x3c6dc40 (389 B, one caller 0x44dcd90) collects a parallel iterator into a `Vec` of 56-byte entries through the
  Rayon `ParallelExtend` dispatcher 0x3d9e0b0, sorts it with a stable sort (insertion sort 0x43751a0 up to 20
  entries, `driftsort_main` 0x37002a0 above), calls 0x3d9b730, then builds a `VecDeque` and calls
  `VecDeque::shrink_to(0)` (0x45676d0) for at most 64 entries, or collects a `BTreeMap` (0x3889e10) above that and
  stores the niche tag 0x8000000000000000. That is the two forms of `L1Map`.
- 0x3d9b730 compares the 20 bytes at offset 0 of neighbouring entries and, on equality, swaps the two entries
  before dropping one. So the closure keeps the later value of each key: `if a.0 == b.0 { swap(a, b); true }`.
- Six sibling collects (0x3c6d7b0, 0x3c6d940, 0x3c6dac0, 0x3c6ddd0, 0x3c6df60, 0x3c6e0e0) call their own dedups
  (0x3d99ff0, 0x3d992b0, 0x3d99c40, 0x3d9b8d0, 0x3d9b560, 0x3d9ba40) of other entry types; they are not matched here.

Inference: the value type is not established. `[u64; 4]` is a stand-in of the observed size and alignment; the dedup
only moves values, so any 32-byte, 8-aligned value gives this body. The collect itself is not matched: the probe's
`from_par_iter` is 391 B against 389 B (the target calls `driftsort_main` through the GOT and keeps one epilogue).

## Replay

```sh
python3 research/work-items/RE-001-i3912-l1map-par-dedup/check.py --out <new directory>
python3 tools/run_tests.py --only tests/test_i3912_l1map_par_dedup.py
```
