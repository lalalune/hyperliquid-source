# Three slice destructors reached from nine call sites

RE-001 / #3906, foundation, rust-core, Linux x86-64 node 115.

RE-010-i3919-exchange-begin-block-drops-wave5 identified 0x24abed0
as an unmatched slice drop. Its probe inlined the tree step. Here a
ThinLTO build retains slice, vector, row and tree iterator drop pointers
together and keeps the step out of line. The carrier follows
RE-001-node115-foundation-nested-row-cleanup. It demonstrates a layout,
leaving concrete key, value and owner types unresolved.

| Registered parent | Three call offsets | New slice | Remaining row | Tree step |
| --- | --- | --- | --- | --- |
| 0x2c8e550 | 107, 118, 184 | 0x24abed0 | 0x24ab870 | 0x2445350 |
| 0x3d89280 | 85, 96, 162 | 0x452d790 | 0x452ce80 | 0x3905690 |
| 0x5629de0 | 107, 118, 184 | 0x57d9370 | 0x57d8590 | 0x51dcbd0 |

The parents compute a 40-byte row address and call the slice destructor
for the split spans and on unwind. The slices advance by 40. Each uses
sized free slot 0x64df4a0 (+190), its tree step (+231), its remaining
row (+285), unwind resume 0x63f0a50 (+298) and panic slot 0x64df4c0
(+304). Each 155-byte residual drop matches outside two fields, reaching
the same allocator slot and the corresponding tree step. Rebuilding
with 16-byte inner pairs instead of 32 changes just +185 and +90 in
the slice and residual row respectively.

Only three 308-byte slice FDEs count, 867/924 raw and 864/864 outside
compiler fields. The verifier tests one mutation per byte. Parents,
rows and tree steps already have records. Tree bodies are not inferred.

Run at repository root with Rust 1.95.0, the x86-64 Linux target,
Capstone and the pinned inputs.

    python3 research/work-items/RE-001-i3906-slice40/verify.py
    PYTHONPATH=tests python3 -m unittest test_slice40_115
