# Classify the files that can populate a RocksDB checkpoint inventory

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

Checkpoint discovery selects a height but does not tell an offline consumer which files inside a RocksDB directory belong to the table, descriptor, log and blob inventories. This packet resolves selected ordinary filename classes.

## What the target establishes

The long ParseFileName overload compares the fixed names and prefixes before invoking numeric conversion. In the numeric suffix path, both sst and ldb select a table file; the archive route is specific to a WAL. An OPTIONS temporary suffix maps to a temporary file, while MANIFEST uses a fully consumed decimal number. The emitted type numbers are the native library enum projection, not node shard selectors.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The census identifies the object code. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

The public parser classifies thirteen ordinary filenames and rejects four near misses. It reports the original WAL number under archive/ and distinguishes archive and active log classes with its extra output argument. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

This is a classifier for ordinary storage filenames, not path authorization, a directory scan, info-log rotation or an exhaustive invalid-name grammar. The Rust entry point deliberately accepts canonical names; it does not model incidental permissive parsing of suffixes in every native branch.

## Reproduce

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-checkpoint-file-inventory-115')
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
print('1 ELF function ranges and 21 instruction windows matched')
PYVERIFY
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test checkpoint_file_inventory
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

## Review follow-up

The native parse path at `0x603f1dc` recognizes one leading slash and the decimal helper at `0x61d0df0` accepts variable-width digit runs. Six-digit formatting is a writer convention. The parser's class/number pair is a logical ID, so inventory consumers must retain the original path and detect duplicate IDs before creating an index. The independent source probe now records narrow and wide numbers, a single slash, and a rejected second slash. The Rust compatibility test covers the same cases.

[RocksDB 8.1.1 filename parser](https://github.com/facebook/rocksdb/blob/v8.1.1/file/filename.cc#L272-L389)
