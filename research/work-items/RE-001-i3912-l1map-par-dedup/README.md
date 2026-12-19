# RE-001 · #3912: Vec::dedup_by of the L1Map parallel collects

Issue #3912 (found on the action-wire-p03 part list; the code belongs to `foundation`). Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was
not run.

## Result

The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks, vendored Rayon 1.10.0) compiles
`Vec::dedup_by` for three entry types. The census over every FDE of the same size finds each body only at its address.
3 newly registered windows, 1,167 B, component `foundation`, dependency tag `rust-alloc` (alloc generics
instantiated for a first-party closure). `offline.log` holds the commands and their output.

| #115 function | Called by collect | Entry | Value stand-in | Bytes equal |
| --- | --- | ---: | --- | --- |
| 0x3d9b730 | 0x3c6dc40 | 56 B | `[u64; 4]` | 416/416 raw, no relocation fields |
| 0x3d99ff0 | 0x3c6d7b0 | 20 B | `()` (key only) | 290/290 raw, no relocation fields |
| 0x3d9b560 | 0x3c6df60 | 48 B | `Vec<[u64; 6]>` | 453/453 outside relocation fields, 453 raw of 461 |

Already registered, no credit here: the probe's 40-byte entry body (`[u64; 2]` stand-in) equals 0x3d9b8d0 (called by
collect 0x3c6ddd0) and its twins 0x3d99140, 0x3d99e80, 0x5b2cf00 and 0x5b2d650, all held by the heartbeat
`Vec::dedup_by` windows.

## Observations (from the #115 code)

- 0x3c6dc40 (389 B, one caller 0x44dcd90) collects a parallel iterator into a `Vec` of 56-byte entries through the
  Rayon `ParallelExtend` dispatcher 0x3d9e0b0, sorts it with a stable sort (insertion sort 0x43751a0 up to 20
  entries, `driftsort_main` 0x37002a0 above), calls 0x3d9b730, then builds a `VecDeque` and calls
  `VecDeque::shrink_to(0)` (0x45676d0) for at most 64 entries, or collects a `BTreeMap` (0x3889e10) above that and
  stores the niche tag 0x8000000000000000. That is the two forms of `L1Map`.
- 0x3d9b730 compares the 20 bytes at offset 0 of neighbouring entries and, on equality, swaps the two entries
  before dropping one. So the closure keeps the later value of each key: `if a.0 == b.0 { swap(a, b); true }`.
- The sibling collects 0x3c6d940, 0x3c6dac0 and 0x3c6e0e0 call dedups of other entry types (0x3d992b0, 0x3d99c40,
  0x3d9ba40); they are not matched here.

Inference: the value types are not established. The stand-ins have the observed size and alignment. For 0x3d9b560
the dropped duplicate frees a buffer of `cap * 48` bytes with no per-element drop, so the value is a `Vec` of a
48-byte plain type; `[u64; 6]` stands in for it. The collect itself is not matched: the probe's
`from_par_iter` is 391 B against 389 B (the target calls `driftsort_main` through the GOT and keeps one epilogue).

## Replay

```sh
python3 research/work-items/RE-001-i3912-l1map-par-dedup/check.py --out <new directory>
python3 tools/run_tests.py --only tests/test_i3912_l1map_par_dedup.py
```
