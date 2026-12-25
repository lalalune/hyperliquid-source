# RE-001 #3906 · Owning iterator drops that reload capacity

Foundation allocation, rust-core. Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ebd3496127. Can the same MIT [Rust iterator source](../RE-001-node115-owning-iter-2de2350/it81.rs)
account for two longer drops while preserving the typed callees?

## Evidence

ELF virtual addresses, exclusive ends. Each parent is a complete
230-byte .eh_frame FDE. Calls are checked from caller FDE starts.

| Body | Caller sites | Tree | Slice | Row |
|---|---|---|---|---:|
| 0x4ded240..0x4ded326 | 0x4d537c8 | 0x5255190 | 0x57d8de0 | 88 |
| 0x562dd40..0x562de26 | 0x5605bae, 0x5605d68, 0x5609ad8, 0x5609c77 | 0x5254400 | 0x57dcb00 | 56 |

The tag test at +11 selects a split deque for tag 2, otherwise a
tree tail jump at +84. For the deque, +110 and +121 call the row
slice destructor, and +187 protects the remaining slice on unwind.
Both +126 and +192 load capacity again from [rbx+8] before the
zero test and release. The first model holds a callback pair and the
second a map of such pairs after a 24-byte key. Names, callback
tables, payloads and the original compiler settings remain inferred.

## Comparison

Default ThinLTO retains the capacity across both slice calls and gives
218 bytes. Varying LLVM's memory dependence block limit gives 232 bytes
at four and 230 at five. The latter yields 202 and 206 raw equal bytes
respectively, all 396/396 equal outside ten PLT32 and six GOTPCREL
four-byte fields with addend -4. Each linked destination is checked.
All four tree and slice symbols referenced by the same build qualify
over their full FDEs too. CIE with normalized personality, CFA and
LSDA agree, including 66 parent LSDA bytes. Existing helper windows
receive no further credit. comparison.json contains both controls,
parent bytes, hashes, operands, unwind bytes and helper comparisons.
No claim of original flag recovery, recursive data or helper closure,
linked placement, whole-component identity or gate change.

## Reproduce

Use two fresh directories from the repository root on Linux x86-64,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3 and Capstone
5.0.7. build.sh uses the locked offline allocator, overflow checks,
16 units, ThinLTO, -Copt-level=3, v0 symbols and linker=true.
No executable is run. Both builds agree. A shortened body or FDE and
one low-bit mutation per byte fail independently.

```sh
r=research/work-items/RE-001-node115-iter-reload-4ded240
for i in a b; do bash "$r/build.sh" "work/reload81$i"; done
python3 -B "$r/check.py" work/reload81a work/reload81b | diff -u "$r/offline.log" -
(cd "$r" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

For regeneration append `--write` to the checker. For registration
use `--register` and run `make catalogue`. Next test the same capacity
reload in 80-byte rows at 0x2931280 with nested map cleanup.
