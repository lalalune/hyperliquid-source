# RE-002 #3929 · QuestionSpec pair and value decoding

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 1972433264. RR04 ELF integration, foundation vendored dependencies.
ELF virtual addresses, exclusive ends. Static analysis only.

## From the tuple vtable to the value

The [outer reader](../RE-002-i3929-elf-question-seq/) at 0x3fc5570
calls 0x4700820 at 0x3fc5635. That visitor calls 0x3f6f340 at
0x47008c8. The [tuple census](../RE-002-i3929-elf-tuple-tables/)
found three references to 0x647c030 in this FDE. Here the full
compiler section matches, including the number decoder at field +335
and the call at 0x3f6f4f0 to 0x3feea40. The compiler relocation at
+433 must select the exact object section compared for the latter.

| Complete FDE | Compiler role | Raw | Fields | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| [0x3f6f340,0x3f6f7ff) | SeqAccess next_element_seed | 1103/1215 | 29 | 1099/1099 |
| [0x3feea40,0x3ff0451) | deserialize_struct | 6188/6673 | 127 | 6165/6165 |

The [records](records.json) contain unplaced [source](body.bin)
offsets, hashes and every four-byte PC32, PLT32 and GOTPCREL field.
The [log](offline.log) preserves the operands, GOT and PLT resolutions,
raw equality counts, source sections, FDE positions and unwind results.
The checker also compares immediate callees and table methods. All 27
distinct F rows have equal unwind comparisons. Only the two rows above
are registered. No credit for other drops, helpers or literals.

## RELRO and field evidence

* 0x647c030 +24 selects 0x38db600, which writes `a tuple of size 2`
  at 0x7a0390. The value decoder's field +4967 selects 0x647f960.
  Its +24 selects 0x3c4d350, writing `struct QuestionSpec` at 0x7ba942.
  Both vtables have size zero and alignment one.
* Four value length errors use the 16-byte slice at 0x647d650 and
  0x647b348, the size-16, alignment-eight Expected table with method
  0x5c4f180. The 35 bytes at 0x7c4a28 read
  `struct QuestionSpec with 5 elements`. A separate assertion compares
  the compiler's literal and the four exact referencing instructions.
* The compiler's field spellings are `N`, `D`, `u`, `o` and `so` at
  0x7c4a27, 0x7c3562, 0x7c1f6d, 0x7c1b66 and 0x7c3374. The missing
  and duplicate field formatting templates are at 0x4325c4 and
  0x43351a. The model defaults `so`. The complete comparison supports
  that model without identifying the original source or key type.
* The four Locations select read.rs 570:9 via 0x647dd08 and de.rs
  1750:17, 1838:17 and 1849:17 via 0x647de00, 0x647f5d0 and 0x647f5e8.
  D rows preserve prior compared lengths. All eight records match
  across 208 bytes including eight RELATIVE slots. Six had zero
  compared bytes in the historical data-objects snapshot. Prior
  packets cover several of these, including the tuple and the slice.
  No data registration, first-party credit or change to gates.

## Controls and unknowns

The [checker](check.py) adapts the outer reader's replay. It rejects
a shifted addend, missing slot, changed data word, neighboring string,
truncated extent, flipped instruction and swapped bodies. The four-unit
outer reader build gave 7,319 bytes against 6,673 for the value.
The current run leaves four immediate callees different in length.

| Destination | Role | Target | Model |
| --- | --- | ---: | ---: |
| 0x3ef1a90 | peek_error | 102 | 207 |
| 0x5c56b60 | StrRead parse_str | 619 | 1069 |
| 0x3fbe720 | nested sequence | 961 | 767 |
| 0x3fc5930 | nested sequence | 1048 | 871 |

The [reader error comparison](../RE-002-node115-json-reader-error-copies-link/)
independently covers 0x3ef1a90. The outer visitor 0x4700820 remains
open at 1,082 target bytes against 1,126 in this probe. Its compiler
section is selected by its call to the pair decoder. The allocator, unwind runtime, transitive helper graphs and
linker choice between equivalent bodies remain outside this comparison.
Next follow the nested readers via +875/+5123 and +1615/+4684.

## Reproduction

Linux x86-64, Rust 1.95.0, Python 3.12.3, Capstone 5.0.7. The
[build](build.sh) uses the [RE-010 harness](../RE-010-alt-trading-state-json-decoders/harness/)
with the outer [context](context.rs), serde_json 1.0.152, ThinLTO, O3,
overflow checks, second feature and twelve library codegen units.
It makes the duplicate-key value drop explicit in scratch space.
The script compiles objects only. Run from repository root.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-question-pair
for d in pair-a pair-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "work/$d" --check >"work/$d.log"
    cmp "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
