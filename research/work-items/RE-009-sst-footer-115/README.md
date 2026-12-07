# Locate the metaindex and index in block-based SST footers

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The storage reader could follow a supplied BlockHandle but could not obtain the table handles from a file itself. The [existing magic study](../RE-001-footer-magic-115/README.md) ends at the entry gate. This reader joins the following native decoder to the existing Rust handle codec.

## What the target establishes

In Footer::DecodeFrom, 0x6168f08 reads the format version preceding the magic. 0x6168f10 and 0x6168f1a gate the supported version and 53-byte current tail. At 0x6168f3d the unsigned checksum selector must be at most four. The legacy arm selects 48 bytes and CRC32c. Two calls to 0x6167e30 consume the metaindex and index handles in that order. For a block-based table the output therefore gives two extents into the same file. The reader checks the block-based magic at entry and preserves the caller’s ability to bounds-check each extent.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The census identifies the object code. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

The published FooterBuilder emitted both legacy and v5 footers with nontrivial handle offsets. The Rust integration test reads the exact emitted bytes and resolves both payloads through OfflineBlockReader. A second test distinguishes an unsupported version, checksum selector, different table type and truncated current footer. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

The fixture independently validates the footer bytes and their two handles. Compression, block checksums and interpretation of the block contents are subsequent operations. No production SST was needed.

## Error precedence for incomplete suffixes

The native current-magic branch tests the version at 0x6168f14 before the
length at 0x6168f1a. The reference checks these in the same order. The test
covers 48–52 byte suffixes carrying a supported version or version 6. Readers
doing partial I/O should request the complete 53-byte suffix when available
before interpreting the typed decoding error.

## Reproduce

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-sst-footer-115')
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
print('1 ELF function ranges and 17 instruction windows matched')
PYVERIFY
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test sst_footer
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
