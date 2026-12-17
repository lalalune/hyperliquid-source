# Read prefix-compressed keys and restart offsets in ordinary SST data blocks

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The storage code can locate a block by handle. Its block reader previously returned raw bytes without reconstructing sorted data keys that share their predecessor’s prefix.

## What the target establishes

BlockBuilder::Finish appends the restart offsets as fixed32 values before the footer word. In a binary-search data block the footer gives their count. DataBlockIter::NextImpl reads the shared-key, unshared-key and value lengths; the slow form uses three varint32 decodes. A restart resets shared length to zero. The Rust reader combines the retained prefix with the new suffix and checks the restart offsets against actual entry starts.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The census identifies the object code. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

The upstream builder emits identical logical rows at restart intervals one, two and four plus an empty block. Rust consumes all four authentic byte sequences. Negative tests change a restart offset and a prefix length and check that reconstruction stops. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

This reader handles ordinary binary-search data blocks with full values. Index-value delta blocks, hashed restart annexes and the file-level compression trailer are separate formats.

## Table ordering contract

The reference table builder requires strictly increasing keys under its internal
comparator. Its forward iterator reconstructs the keys without comparing them.
This reader likewise checks entry and restart structure. Strict internal-key
order and uniqueness belong to the table layer, which knows the comparator.

## Reproduce

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-sst-restart-block-115')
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
print('2 ELF function ranges and 28 instruction windows matched')
PYVERIFY
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test sst_restart_block
```

Set `ROCKS` to the absolute path of the unpacked archive's `rocksdb` directory. Compile the clean public reference source on a Unix host, then run the following inside this evidence directory. The library build produces make_config.mk with the flags for its host.

```sh
(cd "$ROCKS" && ROCKSDB_DISABLE_SNAPPY=1 ROCKSDB_DISABLE_TBB=1 ROCKSDB_DISABLE_LZ4=1 ROCKSDB_DISABLE_ZSTD=1 DEBUG_LEVEL=0 PORTABLE=1 DISABLE_WARNING_AS_ERROR=1 make -j4 static_lib)
make -f - ROCKS="$ROCKS" OUT="$(mktemp -d)/reference" replay <<'MAKE'
p := $(abspath .)
include $(ROCKS)/make_config.mk
ifeq ($(shell uname -s),Darwin)
probe_ldflags := -Wl,-dead_strip
endif
replay:
	$(CXX) -std=c++17 -DNDEBUG $(PLATFORM_CXXFLAGS) -I$(ROCKS) -I$(ROCKS)/include $(p)/reference.cc $(ROCKS)/librocksdb.a $(probe_ldflags) $(PLATFORM_LDFLAGS) -o $(OUT)
	$(OUT) | diff - $(p)/expected.txt
MAKE
```
