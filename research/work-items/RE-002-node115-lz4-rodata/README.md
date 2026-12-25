# RE-002-node115-lz4-rodata: lz4-sys read-only data referenced by lz4 code in node #115

Status: **closes the lz4-sys .rodata references** of the registered lz4-sys windows: all 26 distinct rip-relative .rodata
targets of those windows now lie in data windows. 22 new data windows (516 B), 3 pieces already registered by others.

## What is registered

- 3 named tables, each a whole input section, unique in #115 .rodata: dec64table (0x986260, 32 B) and inc32table (0x986280, 32 B)
  from lz4.o, clTable (0x9862a0, 156 B) from lz4hc.o.
- 19 merged constants (18 x 16 B from .rodata.cst16, 1 x 8 B from .rodata.cst8) 0x451030..0x459d08.

## Method and its limits (observations vs inference)

- Observed: every piece's bytes in #115 equal the bytes recorded by RE-002-node115-lz4-source-link/linked-comparison.json
  (bound to that packet's MANIFEST digest). That rebuild placed the lz4-sys 1.9.4 objects and compared their fixed-up text raw-equal.
- Inference carried over from the source link: a merged 16-byte constant occurs at several aligned places in .rodata; the source link
  chose the address inside the shortest span covering one hit of each constant, and its raw-equal text fixups point there.
  This packet adds an independent check: capstone over every registered native-library window lists who references each address.
- Shared pieces: 0x451af0 and 0x451ea0 are also referenced by bzip2-sys code (said in their labels); 0x452930 (rocksdb window) and
  0x455ea0 (dobj window) were already registered and are not recredited. Linker constant merging makes these one object for all users,
  so the owner tag native-libraries covers every user; the lz4 label is the first crate that names them in the source link.

## Reproduce

    python3 research/work-items/RE-002-node115-lz4-rodata/verify.py          check pool.bin, records.json and the shard
    python3 research/work-items/RE-002-node115-lz4-rodata/verify.py --write  regenerate them

No build cache is needed. offline.log holds the commands and outputs.
