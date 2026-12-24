# RE-002 · Zstandard function-pointer data in .data.rel.ro

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation, native-libraries dependency (zstd-sys 2.0.13+zstd.1.5.6). Based on f0f08db722.

## What this registers

One data window, node115-zstd-ptrtables-64d9ea0: the run 0x64d9ea0..0x64da158 (696 B) of .data.rel.ro.
It holds nine complete GCC input sections in link order, with zero alignment fill between them:

| VA | Bytes | Object | Section | Slots (non-null / null) |
| --- | ---: | --- | --- | --- |
| 0x64d9ea0 | 320 | zstd_compress.o | .data.rel.ro.blockCompressor.0 | 33 / 7 |
| 0x64d9fe0 | 96 | zstd_compress.o | .data.rel.ro.rowBasedBlockCompressors.1 | 12 / 0 |
| 0x64da040 | 96 | zstd_opt.o | .data.rel.ro.local.getAllMatchesFns.0 | 12 / 0 |
| 0x64da0a0 | 24 | zstd_v02.o | .data.rel.ro.local.decompress.4 | 3 / 0 |
| 0x64da0c0 | 24 | zstd_v03.o | .data.rel.ro.local.decompress.4 | 2 / 1 |
| 0x64da0e0 | 24 | zstd_v04.o | .data.rel.ro.local.decompress.4 | 2 / 1 |
| 0x64da100 | 24 | zstd_v05.o | .data.rel.ro.local.decompress.3 | 2 / 1 |
| 0x64da120 | 24 | zstd_v06.o | .data.rel.ro.local.decompress.5 | 2 / 1 |
| 0x64da140 | 24 | zstd_v07.o | .data.rel.ro.local.defaultCustomMem | 2 / 1 |

records.json gives the source symbol or section of every slot, for example ZSTD_compressBlock_fast,
ZSTD_compressBlock_lazy2_row, HUFv05_decompress4X2, the local ZSTD_btGetAllMatches sections and ZSTDv07_defaultAllocFunction.

## Evidence (observed)

verify.py CACHE rebuilds the zstd-sys objects with the recipe of RE-002-node115-zstd-source-link
(rebuild.build, Ubuntu GCC 13.3, pinned lock), reruns that packet pointer_tables binding, and requires the result to equal
the nine tables in its linked-comparison.json. Then, per table:

- the source section bytes equal the #115 bytes (the file stores zeros in relocated slots; .rela.dyn carries the values);
- the dynamic relocations inside the table are exactly the non-null slots, each one R_X86_64_RELATIVE with addend equal to the
  source relocation target at its placement, and each destination is the start of a registered native-libraries code window;
- null slots have no source relocation and no dynamic relocation;
- the same slot vector shifted by 8 bytes either way does not match;
- the fill before each section is smaller than its alignment, zero, and has no relocation.

verify.py without arguments checks the committed compiled.bin and records.json against #115 and the registry only
(the test uses this mode). offline.log holds the raw output of both modes.

## Method note

The relocation addends are not an independent link. They are the placements of the source functions that
RE-002-node115-zstd-source-link solved against the .text of #115 (each placement is a raw-equal code window). What this
packet adds is that the complete source slot vectors, nulls included, agree with the dynamic relocations and bytes of #115
at exactly one location each.

## Not covered (open)

Zstandard references into merged string and constant sections (.rodata.str and .rodata.cst) and its four .bss objects are
not registered here. Other native libraries .data.rel.ro and .data objects (RocksDB, jemalloc, libz, bzip2, lz4, blake3)
stay open in the small-deps inventory.
