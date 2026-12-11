# Bind blob file header, record and footer checks to the storage reader

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The native write-path map established blob creation but did not join the corresponding three read boundaries or specify how to validate an embedded value independently of its header.

## What the target establishes

The file reader recognizes a 30-byte header, magic 0x248f37 and version 1. The footer consumes 32 bytes and checks a masked CRC. The 32-byte record header carries three little-endian u64s (key length, value length and expiration) and two checksums. DecodeHeaderFrom validates the header; CheckBlobCRC extends over the key and value. For a first record with a three-byte key, the stored value starts at file offset 65.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The census identifies the object code. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

The public library emits two whole one-record files, parses each at its true offsets, and checks the payload and footer. A one-byte payload change and a one-byte footer change each fail their corresponding checksum. The TTL field changes independently of the fixture’s embedded zero byte. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

This is an offline contract for uncompressed blob files if present in a checkpoint. It does not establish the live node’s blob-enable configuration or fetch external data.

## Reproduce

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-blob-file-framing-115')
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
print('4 ELF function ranges and 29 instruction windows matched')
PYVERIFY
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
