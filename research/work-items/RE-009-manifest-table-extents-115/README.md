# Recover SST extents and sequence bounds from NewFile4 manifest edits

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The manifest reader’s per-column-family file set needs the table’s path, size, user-key bounds and sequence interval. The outer VersionEdit tag map does not identify where the two kinds of bounds end or how optional fields survive recovery.

## What the target establishes

DecodeNewFile4From reads the file number and size as varints, the two length-delimited internal keys, and the sequence endpoints. A following tagged extension section supplies the path ID and other per-file metadata. A deleted-file edit is separate and has its own level and file number. This ties the byte stream to a table that can be located even outside path zero.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The census identifies the object code. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

The reference replays one level-three addition and a level-one deletion together. It checks the reconstructed file descriptor, both binary key bounds, both independent sequence endpoints, the checksum method and value, and compensated range-deletion bytes. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

This establishes the NewFile4 representation used by the embedded storage engine. It does not infer the file set of an actual production checkpoint or cover all historical file tags.

## Reproduce

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-manifest-table-extents-115')
sys.path.insert(0, 'tools')
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records
data = Path('artifacts/node/115/hl-node').read_bytes()
assert hashlib.sha256(data).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
sections, hdr = unwind_index(data)
_, all_fdes = eh_frame_records(data, sections)
indexed = {(r['start'], r['fde']) for r in hdr}
bounds = {(r['start'], r['end']) for r in all_fdes if (r['start'], r['fde']) in indexed}
for row in csv.DictReader((p/'native.tsv').open(), delimiter='\t'):
    lo, hi = int(row['start'], 16), int(row['end'], 16)
    assert (lo, hi) in bounds and hashlib.sha256(read_va(data, lo, hi-lo)).hexdigest() == row['sha256']
for line in (p/'instructions.txt').read_text().splitlines():
    va, raw, _ = line.split('\t', 2)
    expected = bytes.fromhex(raw)
    assert read_va(data, int(va[:-1],16),len(expected)) == expected
print('2 ELF function ranges and 36 instruction windows matched')
PYVERIFY
```

Set `ROCKS` to the absolute path of the unpacked archive's `rocksdb` directory. Compile the clean public reference source on a Unix host, then run the following inside this evidence directory. The library build produces make_config.mk with the flags for its host.

```sh
(cd "$ROCKS" && ROCKSDB_DISABLE_JEMALLOC=1 ROCKSDB_DISABLE_SNAPPY=1 ROCKSDB_DISABLE_TBB=1 ROCKSDB_DISABLE_LZ4=1 ROCKSDB_DISABLE_ZSTD=1 DEBUG_LEVEL=0 PORTABLE=1 DISABLE_WARNING_AS_ERROR=1 make -j4 static_lib)
make -f - ROCKS="$ROCKS" OUT="$(mktemp -d)/reference" replay <<'MAKE'
p := $(abspath .)
include $(ROCKS)/make_config.mk
ifeq ($(shell uname -s),Darwin)
probe_ldflags := -Wl,-dead_strip
endif
replay:
	$(CXX) -std=c++17 -DNDEBUG -fno-rtti $(PLATFORM_CXXFLAGS) -I$(ROCKS) -I$(ROCKS)/include $(p)/reference.cc $(ROCKS)/librocksdb.a $(probe_ldflags) $(PLATFORM_LDFLAGS) -o $(OUT)
	$(OUT) | diff - $(p)/expected.txt
MAKE
```
