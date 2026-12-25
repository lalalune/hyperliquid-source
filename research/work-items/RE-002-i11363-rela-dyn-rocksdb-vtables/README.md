# RE-002 #11363: `.rela.dyn` records of the RocksDB and Snappy data run

- Component ID: `foundation`, dependency `native-libraries`
- Target release and full SHA-256: Linux x86-64 `hl-node` #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation. Part of #11363. No gate is requested. The node is read as data and never run.

## Question and result

[RE-002-i11363-pair23-A-layout](../RE-002-i11363-pair23-A-layout/README.md) counted 1,424,616 B of `R_X86_64_RELATIVE`
records with no registered counterpart, and asked which of them can be generated from rebuilt object relocations
without using the captured addends as input. For the C++ data of RocksDB 8.1.1 and Snappy they can:

**7,680 of 7,680 predicted records (184,320 B) equal the node**, in 4 windows.

| Record points to | Records |
| --- | ---: |
| a function (vtable methods, one `.data` pointer) | 6,147 |
| a `type_info` object | 813 |
| a type name (`_ZTS`) | 720 |

## Method

A record is `(slot address, 8, target address)`. [predict.py](predict.py) derives both addresses from a source link:

1. [build.sh](build.sh) compiles the vendored RocksDB 8.1.1 and Snappy sources with GCC 13.3.0. rust-lld links the
   archives with the 50 C roots of
   [RE-002-node115-rocksdb-snappy-source-link](../RE-002-node115-rocksdb-snappy-source-link/README.md). Only the
   order of the input sections is used.
2. The 10,221 `.text` sections get one translation. It must reproduce every FDE extent of the range, and the 7,226
   census functions must have the compiled body recorded in the censuses.
3. The 1,116 `.data.rel.ro` and 6 `.data` sections are packed in link order. The start of each run comes from the
   RIP-relative operands of the placed functions: 374 operands agree on `0x64c8198`, and 4 agree on `0x64fee68`.
   Every section's bytes must equal the node.
4. The type names are packed in link order from the first section of the run, whose contents occur once in `.rodata`.
   Each of the 723 names must equal the node.
5. Every `R_X86_64_64` of a packed data section to a defined symbol gives one record.

`.rela.dyn` is not an input to these steps. It is read afterwards to find the record of each slot and to compare.
The place of a record in the section (its rank by slot address) is therefore taken from the node, as for the
`.eh_frame_hdr` entries of [RE-002-i11364-elf-layout-data-w2-eh-frame-hdr](../RE-002-i11364-elf-layout-data-w2-eh-frame-hdr/README.md).

The earlier source link found the same two data starts from the RELATIVE pointers themselves. The code operands
used here confirm them independently.

## Why other records are not registered

34,508 slots of registered data windows have an `addend` in their packet's relocation records. Those addends are the node's
own `.rela.dyn` values, so records built from them would compare the node with itself. The panic location
packets that scan the node (for example RE-001-node115-foundation-base-src-locations) also read the file name through
the addend, so finding that name again in `.rodata` proves nothing. Neither source is used.

22 RELATIVE slots inside the run are not predicted. They point into merged string pools, whose placement
this packet does not derive. [summary.json](summary.json) lists them, and the undefined symbols
(`__cxa_pure_virtual`, libstdc++ type information), whose records are symbolic and already registered.

## Differences from the earlier build

The vendored zlib, lz4 and zstd headers are newer than those of the earlier link, and archive members are named by
position. The archive digests therefore differ from the ones in that packet. The checks in step 2 replace the
archive digest: all 7,226 census bodies and the whole FDE sequence agree. Differences outside those bodies and the
compared data are not claimed to be absent.

## Files

- [sections.tsv](sections.tsv): placed data sections. [relocations.tsv](relocations.tsv): one line per record.
- [rela.bin](rela.bin): the computed records. [summary.json](summary.json): counts, starts and archive digests.

## Reproduce

Ubuntu 24.04 g++ 13.3.0-6ubuntu2~24.04.1, binutils 2.42, rustc 1.95.0 (rust-lld), Python 3 with pyelftools. No
network, cargo or registry is used. The build takes about 5 minutes with 8 jobs.

```sh
p=research/work-items/RE-002-i11363-rela-dyn-rocksdb-vtables
$p/build.sh work/rdb 8
python3 $p/predict.py --build work/rdb --register
python3 $p/predict.py --check
python3 $p/predict.py --self-test
python3 -m unittest tests.test_rela_dyn_rocksdb_vtables_115
(cd $p && sha256sum -c MANIFEST.sha256)
```

`--check` and `--self-test` need no compiler. The self-test rejects a target one byte off, a moved slot, two
exchanged targets, a changed symbol addend, a moved section, a resized section and a dropped record.
[offline.log](offline.log) has two clean builds with equal archives and equal outputs.

## Next

The Rust vtables need the same treatment: a link order for one harness, a start from code operands, and targets
placed by code. The 22 string slots need the merged pools of the earlier link.
