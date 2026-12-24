# RE-002-node115-bzip2-data: bzip2-sys read-only and writable data referenced by bzip2 code in node #115

Status: **closes the bzip2-sys .rodata/.data references** of the registered bzip2-sys windows: all 39 distinct rip-relative targets
in .rodata or .data now lie in data windows, except one loop-end pointer sentinel (below). 31 new data windows (3,712 B);
7 pieces were already registered by others and are not recredited.

## What is registered

- .rodata 0x988000 incs (blocksort.o, 56 B, 14 shell-sort increments) and 0x988038 the BZ2_decompress switch table (decompress.o, 160 B).
- .data 0x64feea0 BZ2_crc32Table (crctable.o, 1,024 B) and 0x64ff2a0 BZ2_rNums (randtable.o, 2,048 B). The earlier
  RE-002-node115-bzip2-data-tables packet located both arrays but registered no data window.
- 27 merged .rodata constants (26 x 16 B, 1 x 8 B) of the 34 the bzip2 link resolved; the other 7 were already registered
  (2 by lz4-rodata, 2 by zstd-merged-pools, 1 secp, 1 rocksdb, 1 dobj).

## Method and its limits (observations vs inference)

- Observed: every piece's bytes in #115 equal the bytes from RE-002-node115-bzip2-c-link (linked-tables.bin, linked-data.bin,
  linked-comparison.json constants), whose files are bound here by that packet's MANIFEST digests. That packet links the seven
  libbzip2 1.0.8 units with LLD at the #115 addresses and compares 67,789 code bytes raw-equal.
- Inference carried over from the c-link: a merged constant can occur at several aligned places; the c-link chose the shortest span
  0x4503a0..0x459a58 and its wrong-position controls change code bytes. The split of .tables and .data into input sections follows
  the c-link linker script order (incs then BZ2_decompress; crc32Table then rNums) and the C array sizes.
- Sentinel: 0x987ffc is loaded by lea at 0x6317322 (incs - 4) and only compared with a decremented pointer (loop end); nothing is read
  there, so it is not a data window. verify.py names it in SENTINELS.
- Shared pieces: 6 constants are also referenced by other native crates (records.json shared_with_other_crates); labels name them.

## Reproduce

    python3 research/work-items/RE-002-node115-bzip2-data/verify.py          check pool.bin, records.json and the shard
    python3 research/work-items/RE-002-node115-bzip2-data/verify.py --write  regenerate them

No build cache is needed. offline.log holds the commands and outputs.
