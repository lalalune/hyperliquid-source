# Read persisted block layouts for each checkpoint column family

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

A checkpoint consumer selecting data block geometry needs the persisted settings of its own column family. #7962 checks the reference options loader and configured write buffers; the offline Rust consumer previously had no way to read table settings from a supplied OPTIONS file.

## What the target establishes

The embedded parser ends the previous section on a new header and uses separate section and assignment decoders. In the writer’s canonical block-table format, CFOptions and TableOptions/BlockBasedTable identify the same escaped family by name. The projection reads write-buffer size from the former and block size, restart interval, and format version from the latter. It reports incomplete and unsupported layouts explicitly.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The vendor census identifies the linked RocksDB functions where available. Independently identified callers are labeled in the range listing. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

Create two families with different write-buffer sizes, block sizes, restart intervals and table versions. Read a freshly emitted OPTIONS file using LoadLatestOptions and compare the Rust projection on the same bytes. The second name contains a hash and exercises escaped comment handling. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

This consumer projects explicit settings from ASCII, writer-emitted OPTIONS version 1.1 for block-based tables. It does not supply omitted values from a host RocksDB default or claim the fixture is a production checkpoint.

## Reproduce

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-checkpoint-options-layout-115')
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
print('3 ELF function ranges and 27 instruction windows matched')
PYVERIFY
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test checkpoint_options_layout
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

## Compare a freshly generated capture

Run the reference executable with a temporary output path to record the complete emitted file in hexadecimal. The Rust comparison checks the supplied capture against the independent reference reader's rows. From the repository root:

```sh
"$OUT" /tmp/hl-checkpoint-options-layout.hex
HL_OPTIONS_CAPTURE=/tmp/hl-checkpoint-options-layout.hex cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test checkpoint_options_layout
```
