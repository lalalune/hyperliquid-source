# Verify stored SST block trailers through the offline block reader

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The offline reader currently returns exactly the bytes described by a BlockHandle. A flipped payload or compression tag produces a successful read, even when the original block-based table stored a checksum. The table-wide C++ check in #7969 does not provide individual checked reads to the Rust consumer.

## What the target establishes

At 0x6153850 the target adds one to the block length, loads the stored fixed32 at that boundary and compares it with the result of 0x616bca0. The latter selects the checksum family. CRC32C is masked, XXH32 uses seed zero, XXH64 is truncated to 32 bits and XXH3 hashes the payload before mixing its last byte separately. OfflineBlockReader now verifies the stored bytes and returns the compression tag alongside the borrowed payload.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The vendor census identifies the checksum dispatch object code where available. Independently identified callers are labeled in the range listing. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

Generate ten complete SSTs using the pinned source writer, with all five on-disk checksum codes and two value lengths. The native reader and per-block verifier accept every original block. Both implementations check altered compression bytes and stored checksums. Rust also checks file bounds and a nonzero handle offset. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

Scope is one stored SST block. Checksum type comes from the file footer; decompression, locating the index, and matching a state root are separate operations. This reader uses the MIT-licensed twox-hash 2.1.5 for the three standard xxHash algorithms; it is a reconstruction dependency, not an assertion that the target linked that Rust crate.

## Reproduce

The Rust build uses the checked-in `src/node115-db/vendor/twox-hash-2.1.5` path dependency (MIT); it retains the upstream license and unmodified build inputs. The [published crate archive](https://static.crates.io/crates/twox-hash/twox-hash-2.1.5.crate) has SHA-256 `86a801b3cea342a06d468c8710662aa29e5e05e4f5c0d62f00bbb7f2ad7941c2`. The embedded Cargo workspace excludes the vendor package from workspace membership so its upstream development dependencies remain outside the offline lock graph.

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-sst-block-trailer-115')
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
print('2 ELF function ranges and 24 instruction windows matched')
PYVERIFY
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test sst_block_trailer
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
