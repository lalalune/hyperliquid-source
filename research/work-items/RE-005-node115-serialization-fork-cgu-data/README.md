RE-005 · bincode-fork CGU data sections as data windows (5 windows, 1,105 B raw-equal)
=====================================================================================

- Component: `serialization` (#3907, audit #3929). Identity gate stays false.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Read as data, never run.

Question: the [CGU placement packet](../RE-005-node115-bincode-fork-cgu-reloc-placements/README.md)
checked the read-only data of the dedicated bincode-fork CGU (0x1607c70..0x1609aaa) as two blocks,
but registered no data window. Do those compiled sections equal #115 as whole input sections?

Method
------

[data.py](data.py) takes the compiled sections from the `facts.json` of that packet (rustc 1.95.0 object
files of its `harness/`, reduced by its `rebuild.py`) and finds their #115 addresses with the same
`Placer`. The window bytes come from the compiler facts, with two exceptions that depend on the link:

- the 18 cells of the `<&DecodeError as Debug>::fmt` jump table are computed as
  function VA + compiled label offset - table VA, with the function VA of the matched body (0x16087a0);
- the 28 pointer slots in `.data.rel.ro` are zero both in the compiled sections and in the file. Their
  `R_X86_64_RELATIVE` addends are recorded from #115 `.rela.dyn`. The Placer requires each to name the
  matched function of the CGU or an equal string; the one external slot must name the registered
  rust-std window 0x5ca5610 (`<std::io::Error as Debug>::fmt`).

Contiguous sections are merged into windows. The `std::io::Error` `&dyn Debug` vtable is kept as its own
window with `dependency: rust-std`. [register.py](register.py) writes the
[shard](../../data-windows/serialization-fork-cgu-data.json) and pins `data.bin` and `windows.json`.

Observations ([offline.log](offline.log), [windows.json](windows.json))
------------------------------------------------------------------------

| Window | Bytes | Section | Contents | RELATIVE slots |
| --- | ---: | --- | --- | ---: |
| 0x46a86c..0x46aa2d | 449 | `.rodata` | jump table (72 B) and 41 variant/field name literals | 0 |
| 0x46aa30..0x46aa98 | 104 | `.rodata` | 13 u64 lengths of the IntegerType variant names | 0 |
| 0x6403148..0x64032c8 | 384 | `.data.rel.ro` | 12 `&dyn Debug` vtables (two u64, ten `&T`) | 12 |
| 0x64032c8..0x64032e8 | 32 | `.data.rel.ro` | `std::io::Error` `&dyn Debug` vtable (rust-std) | 2 |
| 0x64032e8..0x6403370 | 136 | `.data.rel.ro` | u32 `&dyn Debug` vtable, 13 IntegerType name pointers (U8 .. Isize, Reserved) | 14 |

58 compiled sections, 1,105 bytes, all raw-equal; `tools/byte_progress.py` reports every window
raw-equal and relocation-qualified. Controls: each window shifted by 1 and by 8 bytes in both
directions (20 placements) and each of the 1,105 single-byte bit flips is rejected. No registered
code or data window overlaps.

Inferences and limits
---------------------

- New data windows only; the code windows of this CGU were already registered by the placement packet.
- The 3 bytes 0x46aa2d..0x46aa30 are alignment padding between input sections and are not claimed.
- The jump-table cells and the slot addends follow from #115 addresses (function VA, `.rela.dyn`); this
  is placement from the target, not an independent link.
- The `.data.rel.ro` windows are in #115 order. In the build the `Duration` vtable (0x6403188) is twelfth,
  not third (noted by the placement packet); each section is compared as compiled, the block order is not
  reproduced by this build.
- Other serialization data (the 113 `.rodata` and 27 `.data.rel.ro` destinations of
  [data-references](../RE-005-node115-serialization-data-references/README.md) outside this CGU) is not
  covered here.

Reproduce
---------

```sh
python3 -B research/work-items/RE-005-node115-serialization-fork-cgu-data/data.py
python3 -B tools/run_tests.py --only tests/test_serialization_fork_cgu_data_115.py
```
