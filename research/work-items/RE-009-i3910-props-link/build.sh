#!/usr/bin/env bash
# Run from repo root on Linux. Save compiler objects only, no native link or execution.
set -euo pipefail
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.95.0
export LIBCLANG_PATH=${LIBCLANG_PATH:-/usr/lib/llvm-18/lib}
input=research/work-items/RE-009-node115-rocksdb-checkpoint-properties
echo "d62e3e83421f2b7c967bc305f05505b9d33953dd401305a14680e1ee49a78fc1  $input/Cargo.lock"|sha256sum -c -
sha256sum -c - <<INPUTS
c0af1485a4414d7f99d6ab27c4823410ab92b1b4c18365054258d1f99141c681  $input/Cargo.toml
55620a640a48f695d55cdaec2ca95f1247ae380a237592ba565416c92eb1bb2b  $input/probe.rs
641017c5c53e864ed9f9fee322b6088950e894be097b20ef37cbf210b2f96a57  src/node115-db/Cargo.toml
b97bb8883b66a2c66666d999c165159ecd52c4931cdfbe36a522c9c40c4355f1  src/node115-db/rocksdb-checkpoint/kv.rs
INPUTS
out=${1:?fresh scratch directory}
mkdir -p "$out"
out=$(cd "$out" && pwd)
mkdir -p "$out/copy/$input"
cp "$input"/{Cargo.toml,Cargo.lock,probe.rs} "$out/copy/$input/"
test -e "$out/copy/src" || ln -s "$PWD/src" "$out/copy/src"
# The two published sys crates missing from the offline registry are
# vendored in this same repository at the versions required by the lock.
vendor="$PWD/src/node115-db/vendor"
manifest="$out/copy/$input/Cargo.toml"
config=(--manifest-path "$manifest" --offline
        --config "patch.crates-io.libz-sys.path=\"$vendor/libz-sys-1.1.33\""
        --config "patch.crates-io.zstd-sys.path=\"$vendor/zstd-sys-2.2.0+zstd.1.6.0\"")
rustc -vV
cargo -V
export CARGO_TARGET_DIR="$out/target"
cargo metadata --format-version 1 "${config[@]}" > "$out/metadata.json"
echo "810db4455bf3c9207e2938053efd903059a1e2e1a825320fa0e1504827c376c1  $out/copy/$input/Cargo.lock"|sha256sum -c -
export ROCKSDB_LIB_DIR=/usr/lib/x86_64-linux-gnu SNAPPY_LIB_DIR=/usr/lib/x86_64-linux-gnu
export ZSTD_SYS_USE_PKG_CONFIG=1
export RUSTFLAGS="-C save-temps --cap-lints allow -C linker=/usr/bin/true"
cargo build --target x86_64-unknown-linux-gnu --release --locked "${config[@]}" \
    --config "profile.release.package.node115-rocksdb-checkpoint.codegen-units=16"
