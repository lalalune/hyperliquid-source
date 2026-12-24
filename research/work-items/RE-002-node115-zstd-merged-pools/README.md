# RE-002 · Zstandard merged strings and constants referenced by zstd code

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation, native-libraries dependency (zstd-sys 2.0.13+zstd.1.5.6). Based on 0a13390ea8.

## What this registers

58 data windows in .rodata, 1,916 B (pool.bin, ascending VA): every unit of a SHF_MERGE section (a NUL-terminated
string or one sh_entsize constant) that a placed zstd function references through a PC32 field, and that no other data
window covers yet. Examples are the ZDICT, COVER and FASTCOVER diagnostics (0x958158 "FSE_normalizeCount error with
offcodeCount", 0x9650e8 "Breaking content into %u epochs ...") and SIMD constants from the .rodata.cst16 and .rodata.cst8 pools.

## Evidence (observed)

verify.py CACHE rebuilds the zstd-sys objects with RE-002-node115-zstd-source-link rebuild.build (GCC 13.3, pinned lock). For each of
the 489 text placements in that packet linked-comparison.json it walks the relocations of the source text section. For every
R_X86_64_PC32 field into a SHF_MERGE section (named by a .LC label or by the section symbol) it reads the displacement from #115,
takes the destination as field address + 4 + displacement, takes the source unit at symbol value + addend + 4 (to the NUL for
SHF_STRINGS sections, else sh_entsize bytes), and requires the #115 bytes there to equal it.

Result: 142 fields, 74 distinct units; 16 are already inside registered data windows (listed in records.json under
already_registered, not credited here), none nests in another, 58 are new. The offline mode (used by the test) rechecks
every window against #115, that the same bytes do not also appear one byte earlier or later, and that no other data window
overlaps. offline.log holds the raw output.

## Notes

- The linker merges equal units across all objects, so a constant registered here can also be used by other libraries; the
  label names zstd because a zstd function references it.
- The destination comes from the #115 displacement, so this registers what zstd code reads; the bytes themselves are the
  compiled source units.
- The four zstd .bss objects have no file bytes and are not registered.
