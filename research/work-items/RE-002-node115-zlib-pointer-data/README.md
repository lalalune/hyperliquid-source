# RE-002 · zlib pointer data in .data.rel.ro

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation, native-libraries dependency (libz-sys 1.1.22, zlib 1.3.1). Based on 78a351584d.

## What this registers

One data window, node115-zlib-relro-64da160: 0x64da160..0x64da2b0 (336 B) of .data.rel.ro, the complete .data.rel.ro
output of the zlib probe link of RE-002-node115-zlib-source-link, five GCC input sections in link order:

| VA | Bytes | Object | Section | Pointer fields |
| --- | ---: | --- | --- | ---: |
| 0x64da160 | 160 | deflate.o | .data.rel.ro.local.configuration_table | 10 |
| 0x64da200 | 32 | trees.o | .data.rel.ro.local.static_bl_desc | 1 |
| 0x64da220 | 32 | trees.o | .data.rel.ro.local.static_d_desc | 2 |
| 0x64da240 | 32 | trees.o | .data.rel.ro.local.static_l_desc | 2 |
| 0x64da260 | 80 | zutil.o | .data.rel.ro.local.z_errmsg | 10 |

## Evidence (observed)

1. libz.a: built alone with cargo build -p libz-sys from the RocksDB probe manifest (RE-002-node115-native-libs-wave2-census/rocksdb0210)
   and the lock RE-002-node115-rocksdb-snappy-source-link/rocksdb-zlib131.lock, Ubuntu GCC 13.3. Its SHA-256 equals the archive pinned by
   the zlib source link (f0e5c975...), so the full RocksDB build is not needed.
2. verify.py LIBZ_A relinks it with that packet link() at the node text base, places .rodata with its ro_layout(), and maps each of the
   25 R_X86_64_64 fields of the probe .data.rel.ro: 10 to text (the configuration_table deflate_stored/fast/slow functions, each the start of
   a registered native-libraries window), 13 to .rodata pieces placed by the zlib source link (static trees, extra-bits arrays, error
   strings), and 2 to the empty string. ro_layout does not place the empty string; for those two slots the addend is read from #115 and
   checked to point at a NUL byte.
3. The relocation vector fits exactly one 32-byte-aligned place in .data.rel.ro of #115; there the bytes equal the probe output with the
   relocated slots zeroed (which equals each libz.a member section byte for byte), and the dynamic relocations inside the extent are exactly
   the 25 fields, all R_X86_64_RELATIVE.
4. verify.py without arguments rechecks compiled.bin and records.json against #115 and the registry (the test uses this mode).

offline.log has the raw output, including overlaps.py and regcheck.py.

## Method note

Addends are not from an independent link: text addresses come from linking the probe at the node text base (each function is a raw-equal
window), .rodata addresses from the zlib source-link placement solved against #115, and the two empty-string addends are taken from #115.
