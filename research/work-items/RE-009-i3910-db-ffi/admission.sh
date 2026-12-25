#!/usr/bin/env bash
# Rebuild the original archive-admission witness through object production.
# Retain Cargo's resolved lock beside the build. No final link or target run.
set -euo pipefail
repo=$(cd "$(dirname "$0")/../../.." && pwd)
out=${1:?new empty directory in work}
mkdir "$out"
out=$(cd "$out" && pwd)
cd "$out"
ln -s "$repo/src" src
fixture=research/work-items/RE-009-node115-archive-admission
mkdir -p "$fixture"
cp "$repo/$fixture"/{Cargo.toml,Cargo.lock,probe.rs} "$fixture/"
# Substitute the six exact versions from the locked vendored source tree.
# Cargo updates its own temporary lock for path dependencies.
vendor="$repo/src/node115-db/vendor"
for name in bindgen-0.65.1 jobserver-0.1.35 librocksdb-sys-0.11.0+8.1.1 peeking_take_while-0.1.2 prettyplease-0.2.37 rocksdb-0.21.0; do
    test -f "$vendor/$name/Cargo.toml"
    printf 'patch.crates-io.%s.path="%s"\n' "${name%-*}" "$vendor/$name" >> patches.toml
done
test -f "$vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb/AUTHORS"
mkdir native
export ROCKSDB_LIB_DIR="$out/native" SNAPPY_LIB_DIR="$out/native"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS CARGO_TARGET_DIR ROCKSDB_STATIC SNAPPY_STATIC
# Only the final Rust invocation skips linking. Cargo must still build and run
# the ordinary proc macros and bindgen, using the supplied RocksDB headers.
cargo_args=(+1.95.0 --config "$out/patches.toml" --config 'profile.release.package.node115-archive-block.codegen-units=1')
cargo "${cargo_args[@]}" metadata --offline --format-version=1 --filter-platform x86_64-unknown-linux-gnu \
    --manifest-path "$fixture/Cargo.toml" > metadata.json
echo "d03e268200d11e268050800027c65336fe693e7031aed2a1c3dd4bbe3cb1e903  $fixture/Cargo.lock" | sha256sum -c -
cargo "${cargo_args[@]}" rustc --release --locked --offline -j1 --manifest-path "$fixture/Cargo.toml" \
    --target-dir "$out/build" -- -Csave-temps -Clinker=true
mkdir objects
cp "$out"/build/release/deps/archive_admission-*.node115_archive_block*.rcgu.o objects/
nm -S objects/*.o |grep 'encoded_input'
