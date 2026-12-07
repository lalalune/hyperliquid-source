# Expand stored Snappy data blocks through the offline SST reader

RE-009 storage, Linux x86-64 node #115. Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline `e1a6cc9d0d4ea8036c929ef5d640857e99dff502`.

The checkpoint reader can locate stored SST bytes and #7972 checks their trailer. A compressed data block still cannot be passed to the existing restart-key decoder. This change exposes its logical contents after the caller selects a block handle.

## What the target establishes

The embedded UncompressBlockData path calls the Snappy length decoder at 0x616c412 before decompressing. Raw Snappy has a length prefix separate from the five-byte SST trailer. The Rust reader dispatches compression codes zero and one, limits output before allocation, and borrows uncompressed bytes. It rejects other codecs and missing trailers.

The [selected instructions](instructions.txt) use ELF virtual addresses. [Native ranges](native.tsv) binds each containing function to the indexed FDE and the embedded RocksDB rebuild census. The vendor census identifies the linked RocksDB functions where available. Independently identified callers are labeled in the range listing. The branch, operand and reference results here establish the narrower behavior described above.

## Independent check

Write three pairs of complete SSTs with the public reference library. Within each pair the same key/value workload uses no compression and Snappy respectively. Native iteration verifies the logical values and upstream Snappy expands the compressed block to exactly the payload of the uncompressed file. The Rust comparison consumes the stored trailer and checks every output byte. The [reference program](reference.cc) was compiled against the public `librocksdb-sys 0.11.0+8.1.1` RocksDB source archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`). Its [recorded output](expected.txt) is from running that source build on macOS arm64. The [source hashes](sources.sha256) identify the files consulted. The captured node was read as data.

The caller supplies a known block extent and an expansion limit. `read_block_contents` returns `UnverifiedBlockContents`, with the exact stored payload, its compression byte, the little-endian stored checksum, and separately labeled unverified logical contents. Before trusting those contents, compare the stored checksum against the original on-disk bytes using the checksum type from the table footer. The regression flips a payload byte under a CRC32C trailer for both raw and valid Snappy blocks, demonstrating that successful decoding is not evidence of integrity and that the exposed trailer detects the change. This does not establish which codec was used by a particular live checkpoint.

## Reproduce

The Rust build uses the checked-in `src/node115-db/vendor/snap-1.1.1` path dependency (BSD-3-Clause); it retains the upstream license and unmodified build inputs. The [published crate archive](https://static.crates.io/crates/snap/snap-1.1.1.crate) has SHA-256 `1b6b67fb9a61334225b5b790716f609cd58395f895b3fe8b328786812a40bc3b`. The embedded Cargo workspace excludes the vendor package from workspace membership so its upstream development dependencies remain outside the offline lock graph.

From the repository root, with the node artifact materialized:

```sh
python3 -B - <<'PYVERIFY'
from pathlib import Path
import csv, hashlib, sys
p = Path('research/work-items/RE-009-sst-snappy-block-reader-115')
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
print('2 ELF function ranges and 15 instruction windows matched')
PYVERIFY
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test sst_snappy_block_reader
```

Set `ROCKS` to the absolute path of the unpacked archive's `rocksdb` directory. The Snappy-enabled reference needs the three source files named by the archived crate's build.rs. From a fresh extracted archive, build on a little-endian Unix host and make the headers and library available before configuring RocksDB:

```sh
SNAPPY_PREFIX="$(mktemp -d)"
mkdir -p "$SNAPPY_PREFIX/include" "$SNAPPY_PREFIX/lib"
pkg="$(dirname "$ROCKS")"
cp "$pkg"/snappy-stubs-public.h "$pkg"/snappy/snappy.h "$pkg"/snappy/snappy-c.h "$pkg"/snappy/snappy-sinksource.h "$SNAPPY_PREFIX/include/"
for unit in snappy snappy-sinksource snappy-c; do
  c++ -std=c++11 -O2 -DNDEBUG -I"$pkg" -I"$pkg/snappy" -c "$pkg/snappy/$unit.cc" -o "$SNAPPY_PREFIX/$unit.o"
done
ar rcs "$SNAPPY_PREFIX/lib/libsnappy.a" "$SNAPPY_PREFIX"/*.o
export CPATH="$SNAPPY_PREFIX/include" LIBRARY_PATH="$SNAPPY_PREFIX/lib"
export CPPFLAGS="-I$SNAPPY_PREFIX/include" LDFLAGS="-L$SNAPPY_PREFIX/lib"
```

Compile the clean public reference source on a Unix host, then run the following inside this evidence directory. The library build produces make_config.mk with the flags for its host.

```sh
(cd "$ROCKS" && ROCKSDB_DISABLE_JEMALLOC=1 ROCKSDB_DISABLE_TBB=1 ROCKSDB_DISABLE_LZ4=1 ROCKSDB_DISABLE_ZSTD=1 DEBUG_LEVEL=0 PORTABLE=1 DISABLE_WARNING_AS_ERROR=1 make -j4 static_lib)
if [ "$(uname -s)" = Darwin ]; then
  /usr/bin/libtool -static -o "$ROCKS/librocksdb.aligned.a" "$ROCKS/librocksdb.a" && mv "$ROCKS/librocksdb.aligned.a" "$ROCKS/librocksdb.a"
fi
make -f - ROCKS="$ROCKS" OUT="$(mktemp -d)/reference" replay <<'MAKE'
p := $(abspath .)
include $(ROCKS)/make_config.mk
ifeq ($(shell uname -s),Darwin)
probe_ldflags := -Wl,-dead_strip
probe_cxxflags := -mmacosx-version-min=11.0
endif
replay:
	$(CXX) -std=c++17 -DNDEBUG -fno-rtti $(PLATFORM_CXXFLAGS) $(CPPFLAGS) $(probe_cxxflags) -I$(ROCKS) -I$(ROCKS)/include $(p)/reference.cc $(ROCKS)/librocksdb.a $(probe_ldflags) $(LDFLAGS) $(PLATFORM_LDFLAGS) $(probe_cxxflags) -o $(OUT)
	$(OUT) | diff - $(p)/expected.txt
MAKE
```
