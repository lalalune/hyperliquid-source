# Project physical storage records into typed checkpoint rebuild rows
HL115-035/036, RE-011. Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
[#2147](../RE-011-evm-db-checkpoint-hashes-115/README.md) already maps the cache-miss prefix scan, the 52-byte suffix, native 88-byte intermediate and batching. The [accepted-value reader](../RE-001-node115-storage-value-decode/README.md) already decodes an individual payload. Implement their composition at the iteration boundary. #7990 concerns an incremental single-slot mutation, which starts with typed limbs instead of a physical key/value iterator.

The cache miss supplies a million-row batch limit to 0x3d4a640. Seek uses the separately stored prefix and length. A key too short for the prefix or a prefix mismatch exits. Within the prefix a wrong suffix length or rejected value advances the iterator. The native normal row stores slot limbs at +0, the address at +32 and decoded value limbs at +56. This source iterator projects the three initialized fields; it does not export padding, calculate a final digest, or access the database itself. Feed it the iterator immediately after seeking to the supplied prefix in bytewise order.

The public RocksDB reference creates two flushes, replaces one value, deletes another and reopens read-only. It emits every visible key/value pair from Seek("Es"), including a wrong-sized key, malformed value, valid and invalid UTF-8 strings, a binary value with a trailing suffix and the first key in the next namespace. The checked-in Rust test consumes that exact output. It compares all 20 address bytes and all eight slot/value limbs for each of the three recovered rows. The expected word bytes come from the independent reference inputs. The post-boundary control checks repeated polling.

From the repository root run `python3 -B research/work-items/RE-011-node115-storage-rebuild-rows/verify.py` with Capstone 5.0.7 and `cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --test storage_rebuild_rows`. To regenerate the physical rows, use the public librocksdb-sys 0.11.0+8.1.1 archive (SHA-256 `d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`).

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

[Offline verification transcript](offline-log.txt).
