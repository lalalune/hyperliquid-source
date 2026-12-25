#!/usr/bin/env bash
# Native Linux x86-64. This builds a typed analysis fixture and never executes it.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-$here/../../..}" && pwd)
mkdir -p "${1:?fresh output directory}"
out=$(cd "$1" && pwd)
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1
cd "$out"
rustc -vV
cargo -V
python3 -V
python3 -c 'import elftools; print("pyelftools", elftools.__version__)'
# For an independent build, use the same RocksDB archive recipe as hub-reference.
if [[ -z ${NATIVE_LIB_DIR:-} ]]; then
    CARGO_PROFILE_DEV_DEBUG=0 cargo build --offline --locked -j1 \
      --manifest-path "$root/src/node115-db/rocksdb-checkpoint/Cargo.toml" --target-dir "$out/rocks"
    libs=("$out"/rocks/debug/build/librocksdb-sys-*/out/librocksdb.a)
    test "${#libs[@]}" = 1
    NATIVE_LIB_DIR=$(dirname "${libs[0]}")
fi
cpp=$(cd "$NATIVE_LIB_DIR" && pwd)
(cd "$cpp" && sha256sum librocksdb.a libsnappy.a)
native="${ARCHIVE_DEPS:-$out/native/release/deps}"
if [[ -z ${ARCHIVE_DEPS:-} ]]; then
    export CARGO_TARGET_DIR="$out/native"
    export CARGO_ENCODED_RUSTFLAGS="-Cembed-bitcode=yes"$'\x1f'"-Coverflow-checks=yes"$'\x1f'"--cap-lints=allow"$'\x1f'"--remap-path-prefix=$root=/checkout"
    cargo build --offline --locked --release -j1 \
      --manifest-path "$root/research/work-items/RE-009-i3910-archive-private/Cargo.toml" \
      -p rmp-serde -p serde -p rocksdb -p chrono -p tikv-jemallocator
fi
native=$(cd "$native" && pwd)
export CARGO_TARGET_DIR="$out/build" CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true
export CARGO_ENCODED_RUSTFLAGS="-Cembed-bitcode=yes"$'\x1f'"-Coverflow-checks=yes"$'\x1f'"--cap-lints=allow"
for crate in node115-base node115-db; do
    cargo build --quiet --locked --offline --release -j1 --lib --manifest-path "$root/src/$crate/Cargo.toml"
done
deps="$out/build/release/deps"
flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=1
       -Cembed-bitcode=yes -L "dependency=$deps" -L "dependency=$native")
for crate in node115_base node115_db chrono anyhow rocksdb tikv_jemallocator; do
    case "$crate" in rocksdb|tikv_jemallocator) dir=$native ;; *) dir=$deps ;; esac
    files=("$dir"/lib"$crate"-*.rlib)
    test "${#files[@]}" = 1
    flags+=(--extern "$crate=${files[0]}")
    (cd "$dir" && sha256sum "$(basename "${files[0]}")")
done
flags+=(-L "dependency=$out")
rustc "${flags[@]}" --crate-type=rlib -Ccodegen-units=4 --crate-name node115_rocksdb_checkpoint \
    "$root/src/node115-db/rocksdb-checkpoint/lib.rs" -o "$out/libnode115_rocksdb_checkpoint.rlib"
flags+=(--extern "node115_rocksdb_checkpoint=$out/libnode115_rocksdb_checkpoint.rlib")
rustc --crate-name writer_api --crate-type=rlib --edition 2024 -Copt-level=3 -Coverflow-checks=yes \
    -Ccodegen-units=1 -Cembed-bitcode=yes "$here/writer_api.rs" -o "$out/libwriter_api.rlib"
link=(-L "native=$cpp" -lstatic=rocksdb -lstatic=snappy -ldylib=stdc++
      -ldylib=bz2 -ldylib=z -ldylib=zstd -ldylib:+verbatim=liblz4.so.1 -Clink-arg=-Wl,--emit-relocs)
for mode in selected partition original; do
    python3 -B "$here/prepare.py" "$root" "$mode" "$mode"
    units=2
    extra=(--extern "writer_api=$out/libwriter_api.rlib")
    if [[ "$mode" == partition ]]; then
        units=3
    elif [[ "$mode" == original ]]; then
        extra=()
    fi
    rustc "${flags[@]}" --crate-name use_routes -Ccodegen-units="$units" -Clto=thin \
      "${link[@]}" "${extra[@]}" -Csave-temps "$mode/route.rs" --out-dir "$mode"
    echo "$mode cgus=$units objects=$(find "$mode" -name '*.o' | wc -l)"
    sha256sum "$mode"/{route.rs,liner.rs,use_routes}
done
