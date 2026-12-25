# RE-002 #11364 · The three unwind sections of node #115, linked again with the node's linker

- **Component ID**: `foundation` (the whole-section records; function records keep their owners in other packets)
- **Target**: Linux x86-64 `hl-node` #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Toolchain**: rustc 1.95.0 (59807616e 2026-04-14) with its `rust-lld`, which reports LLD 22.1.2, llvm commit
  `1cb4e3833c1919c2e6fb579a23ac0e2b22587b7e`, the string in the node's `.comment`; g++ 13.3.0-6ubuntu2~24.04.1
- **Claim status**: observation for the comparison and the toolchain rules. Marked inferences are below.
- **Static only**: the node is parsed. Nothing that is compiled or linked here is run.

## Question

Does the node's own linker give the node's `.eh_frame`, `.eh_frame_hdr` and `.gcc_except_table` when it gets the
records with empty link fields? Other packets compute the link fields with their own formulas and read each table
address from the node.

## Result

| Section | Bytes | Equal after linking |
| --- | ---: | ---: |
| `.eh_frame` | 7,803,772 | 7,803,772 |
| `.eh_frame_hdr` | 1,082,516 | 1,082,516 |
| `.gcc_except_table` | 2,900,276 | 2,900,276 |

**This is a result about layout and link fields, not about content.** Where no compiler output is registered, the input holds
the node's own bytes. By origin, at the time of writing ([summary.json](summary.json) has all rows):

| Origin of the 11,786,564 bytes | Bytes |
| --- | ---: |
| Written by the linker: header and search table | 1,082,516 |
| Written by the linker: CIE pointers, function starts, table addresses, personalities, type entries | 1,293,260 |
| Compiler output registered in data windows: FDEs and tables | 8,147,269 |
| Compiler output: common records without their personality pointers, zero bytes after Rust tables | 115,749 |
| Zero word at the end, and zero bytes between C++ tables | 421 |
| **Placeholder from the node, not evidence:** FDEs | 551,056 |
| **Placeholder:** tables of functions | 479,453 |
| **Placeholder:** tables that no FDE names | 116,840 |

## What the input takes from the node

- Start and size of every function, and the address of each output section.
- Order: `.text` order. The exception is 1,931 GCC `.cold` parts, which lie before their function in `.text` and after it in
  `.eh_frame`. The Rust records have no exception.
- Positions and content of the 5,269 tables that no FDE names (3,777 Rust, 1,492 C++).

The linker derives everything else: one group per common record, FDE and table addresses, the sorted search table, alignment.

## Rules for object files

`layout.py --toolchain` checks these against the compilers:

1. rustc ends every table on a multiple of four bytes. All 720 table sections of the std rlibs and the probe have such a size.
   **So the 115,669 zero bytes after the node's Rust tables are compiler output inside the table's section, not linker padding.**
   Without them the linked section is three bytes short, because no table follows the last one.
2. g++ gives a table section alignment 4 if it has a type table, otherwise 1. That gives all 417 zero bytes between C++ tables.
3. `rust-lld --gc-sections` drops an unused function with its FDE and keeps its table: 28 table bytes with and without the
   option, 1 FDE instead of 4.

**Inference from rule 3:** the 5,269 unreferenced tables belong to functions that were compiled into the link and dropped as
unused. [RE-002-i11364-lsda-section-audit](../RE-002-i11364-lsda-section-audit/README.md) counted them; it had the reason as
an inference too, without a test. The probe shows that this linker does it, not which function each table had.

## Data windows

Five windows, 104 bytes: the 12-byte search-table header, the three common records (88 bytes) and the zero word at the end.
Their source [fixed.bin](fixed.bin) is the linked output; the common records in [cies.bin](cies.bin) are compiled from
[probe.rs](probe.rs) and [probe.cc](probe.cc). The number of entries in the header is the number of FDEs in the input.

## Normalizations

None on the comparison: whole sections, raw. On the input, the CIE pointer is written for the object, and pc_begin, table address,
personality and type entries are zero with an `R_X86_64_PC32` relocation. Personality and type slots are absolute symbols at
the node's slot addresses. `.text` is zero-filled. The 16 objects are runs of the input order, not the node's codegen units.

## Controls

Rejected: FDEs in plain `.text` order, unreferenced tables left out, Rust tables without their last zero bytes.
Output: [offline.log](offline.log).

## Reproduce

```sh
p=research/work-items/RE-002-i11364-section-link
python3 $p/layout.py --toolchain
python3 $p/layout.py              # under a minute, 100 MB in work/
python3 -m unittest tests.test_unwind_section_link_11364
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Remaining

- 1.15 MB of placeholders: compiler output for these records is the open work of #11364.
- RE-002-i11364-elf-layout-data-w1-lsda and new imports through RE-002-node115-unwind-data-windows take the zero bytes of rule 1
  with the table. Table windows of other packets still end at the last table byte.
