# Decode ordinary WAL mutation batches with per-family sequence numbers

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

#7958 projects source-reference callbacks from a logical batch; #7971 supplies logical payloads from physical WAL fragments. The Rust storage reader has no way to return the mutation sequence, non-default column-family ID and borrowed operands of those bytes.

## What the target establishes

The record reader dispatches on a one-byte tag and uses distinct paths for default and explicit column families. Each counted mutation advances one per-key sequence slot. A LogData record remains visible in order without consuming a slot. The offline decoder checks the header count before delivering the decoded batch.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The vendor census identifies the checksum dispatch object code where available. Independently identified callers are labeled in the range listing. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

Serialize the same mixed batch twice with the reference library, once for the default family and once for family 300. Reopen both byte strings and audit seven handler callbacks, including an empty log datum, a binary key and a 129-byte value. The Rust tests consume the exported bytes and compare each operand and sequence. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

Ordinary per-key sequence mode only. The reader returns typed operands for put, delete, single-delete, range-delete, merge and auxiliary log data. Transaction markers, blob indexes and wide-column records return an unsupported-tag error. No writes or merge-operator evaluation are performed.

## Reproduce

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-wal-logical-mutations-115')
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
print('2 ELF function ranges and 34 instruction windows matched')
PYVERIFY
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test wal_logical_mutations
```

Set `ROCKS` to the absolute path of the unpacked archive's `rocksdb` directory. Compile the clean public reference source on a Unix host, then run the following inside this evidence directory. The library build produces make_config.mk with the flags for its host.

```sh
(cd "$ROCKS" && ROCKSDB_DISABLE_JEMALLOC=1 ROCKSDB_DISABLE_SNAPPY=1 ROCKSDB_DISABLE_TBB=1 ROCKSDB_DISABLE_LZ4=1 ROCKSDB_DISABLE_ZSTD=1 DEBUG_LEVEL=0 PORTABLE=1 DISABLE_WARNING_AS_ERROR=1 make -j4 static_lib)
make -f - ROCKS="$ROCKS" OUT="$(mktemp -d)/reference" replay <<'MAKE'
p := $(abspath .)
include $(ROCKS)/make_config.mk
ifeq ($(shell uname -s),Darwin)
probe_ldflags := -Wl,-dead_strip
probe_cxxflags := -mmacosx-version-min=11.0
endif
replay:
	$(CXX) -std=c++17 -DNDEBUG -fno-rtti $(PLATFORM_CXXFLAGS) $(probe_cxxflags) -I$(ROCKS) -I$(ROCKS)/include $(p)/reference.cc $(ROCKS)/librocksdb.a $(probe_ldflags) $(PLATFORM_LDFLAGS) $(probe_cxxflags) -o $(OUT)
	$(OUT) | diff - $(p)/expected.txt
MAKE
```

## Review follow-up

RocksDB puts the value type in the low byte of each internal key trailer, leaving 56 bits for the sequence. The offline decoder rejects any counted mutation above `(1 << 56) - 1` as `SequenceOverflow`. The header still carries a full-width word and auxiliary log data consumes no slot. Controls cover the maximum, the next value, a batch crossing the boundary and a log-only batch.

[RocksDB 8.1.1 internal key contract](https://github.com/facebook/rocksdb/blob/v8.1.1/db/dbformat.h#L87-L140)
