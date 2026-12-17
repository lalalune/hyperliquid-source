# Resolve external blob indexes against checksum-verified local blob records

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The separate blob-index and record framing packets do not resolve an actual SST reference into a companion blob file. Offline consumers need to verify that the reference addresses the expected key and family before using its value.

## What the target establishes

The external type carries a file number, value offset and stored length. The verified read backs up by the key length and 32-byte record header. The record decoder checks the header CRC, and CheckBlobCRC verifies key and value bytes in that order. The file footer carries a separately masked CRC. The Rust reader requires the same file number, uncompressed file and reference, and matching family and key.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The vendor census identifies the checksum dispatch object code where available. Independently identified callers are labeled in the range listing. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

Enable blob files on an empty reference database, write two values including embedded zero and a 131-byte payload, and flush the memtable. Obtain the actual SST blob-index values through the internal-key iterator, capture the companion blob file and read both values via DB::Get with checksums enabled. Feed these unmodified files and indexes to the Rust reader. Controls cover wrong keys, files, families, lengths, compression and each CRC. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

The evidence covers uncompressed, non-TTL external blob records when supplied by an offline caller. It does not establish that this configuration is enabled in a live node. Inline, expiry-bearing and compressed references have explicit unsupported results.

## Reproduce

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-external-blob-record-reader-115')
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
print('5 ELF function ranges and 42 instruction windows matched')
PYVERIFY
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test external_blob_record_reader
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

The footer stores a fixed-width record count after its magic. The 8.1.1 writer records the total number of blobs, while the point reader decodes the footer without scanning records to reconcile the count. The local complete-file lookup rejects a zero count when resolving a value because a reported empty file cannot contain the requested record. This is a local consistency check. It does not certify the exact count for a nonzero footer. The test changes the count and supplies a valid replacement footer checksum, so rejection does not depend on CRC failure.

[RocksDB 8.1.1 footer codec](https://github.com/facebook/rocksdb/blob/v8.1.1/db/blob/blob_log_format.cc) · [Point reader](https://github.com/facebook/rocksdb/blob/v8.1.1/db/blob/blob_file_reader.cc)
