# RE-002 · Vendor map operations from Waves 5, 6 and 8

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Four incomplete IndexMap and hashbrown windows in the baseline
cover 1,413 bytes. Four already equal windows are excluded. The
[compiler and linkage report](linked-comparison.json) records
1,338 equal raw bytes and 1,374 after direct placements. All
1,413 bytes match after resolving the remaining fields without
masks. All 282 alternate placements, 20 displacement shifts and
1,413 individual bit changes fail.

## Evidence by function

* Wave 5 HTTP iterator drop uses three sized deallocations and
  the unwind resume PLT.
* Wave 5 nested entry uses the nearest outside `202:26` entry
  coordinate and a 56-byte insertion stride. Of the two nearby
  1,018-byte insertion specializations, only 0x3ec6a20 has no
  external call in the scan. The compiler's 1,012-byte helper
  does not match.
* Wave 6 map hashing uses one writer twice. The nearest external
  writer at 0x4ecead0 fails both fields. Rebuild the entire
  function with each of the 16 compiler-compatible writers.
  Only 0x5aa9450 reproduces the recorded FDE digest. The report
  retains all trials. This is selection by target hash.
* The Wave 8 map clone uses the same empty descriptor and
  [436-byte clone](../RE-002-node115-indexmap-wave5-collections-link/)
  as adjacent clones. Two growth calls share 0x43bd550. The
  compiler's 180-byte destructor has many placements elsewhere.
  The 24-byte stride and two raw-table source coordinates restrict
  nearby cleanups to three. Only the 192-byte 0x3ddc930 lacks
  outside calls. The destructor itself remains uncredited.

These four FDEs do not establish the helper code, original lockfile,
system libraries or complete binary.

## Native prerequisite

The nested collections harness also compiles an unrelated RocksDB
binding. Its bundled C++ build failed on this host with undeclared
`uint64_t` in `rocksdb/db/blob/blob_file_meta.h:28`. Both fresh
roots used the existing static `librocksdb-sys 0.11.0+8.1.1` archive
SHA-256 `932ae219fa902027d7e62c676642801e8b44d7eabffd4803b0074de04a1fc477`
at final link time. Set `rocksdb` to the directory containing
`librocksdb.a`. The comparison reads only the Rust objects and
checks every measured body and relocation against the published
censuses. No RocksDB bytes are claimed.

## Offline replay

Use Linux x86-64, Rust 1.95.0, Python 3.14, Capstone 5.0.7 and
pyelftools 0.33. Repeat with two fresh roots. Neither executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-indexmap-vendor-adjacent-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
mkdir -p work
tmp=$(mktemp -d "$PWD/work/w5_http_h2_tokio_rpc-indexmap.XXXXXXXX")
git show d64240cf7f95109830ddee512d71fd7e3526bfe9:research/byte-windows.json > "$tmp/registry.json"
target=x86_64-unknown-linux-gnu
wave=research/work-items/RE-002-node115-rust-vendor-wave5-census
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/w5_http_h2_tokio_rpc/Cargo.toml" \
    --target-dir "$tmp/w5_http_h2_tokio_rpc" -j 2
wave=research/work-items/RE-002-node115-rust-vendor-wave6-census
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/w6_rayon_hashbrown_indexmap_alloc/Cargo.toml" \
    --target-dir "$tmp/w6_rayon_hashbrown_indexmap_alloc" -j 2
wave=research/work-items/RE-002-node115-rust-vendor-wave8-census
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/w8d_hashbrown_indexmap_foldhash/Cargo.toml" \
    --target-dir "$tmp/w8d_hashbrown_indexmap_foldhash" -j 2
wave=research/work-items/RE-002-node115-rust-vendor-wave5-census
ROCKSDB_LIB_DIR="$rocksdb" ROCKSDB_STATIC=1 RUSTFLAGS='-C save-temps' cargo +1.95.0 build --target "$target" --release --locked --offline \
    --manifest-path "$wave/w5_nested_collections_2/Cargo.toml" \
    --target-dir "$tmp/w5_nested_collections_2" -j 2
python3 -B "$packet/rebuild.py" "$tmp/registry.json" "$tmp"
```

The [offline log](offline.log) records both replays.
