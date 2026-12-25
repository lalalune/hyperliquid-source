#!/usr/bin/env bash
# Linux x86-64. Use the archive-private pinned dependency recipe.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(cd "${1:?fresh output folder}" && pwd)
root=$(cd "${2:-"$here/../../.."}" && pwd)
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
cd "$out"
rustc -vV
cargo -V
native="${ARCHIVE_DEPS:-$out/native/release/deps}"
if [[ -z "${ARCHIVE_DEPS:-}" ]]; then
    export CARGO_TARGET_DIR="$out/native" CARGO_INCREMENTAL=0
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
common=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -Cllvm-args=-threads=1
        -Cembed-bitcode=yes -L "dependency=$deps" -L "dependency=$native")
for crate in node115_base node115_db chrono anyhow rocksdb tikv_jemallocator; do
    case "$crate" in rocksdb|tikv_jemallocator) dir=$native ;; *) dir=$deps ;; esac
    file=("$dir"/lib"$crate"-*.rlib)
    test "${#file[@]}" = 1
    common+=(--extern "$crate=${file[0]}")
    (cd "$dir"; sha256sum "$(basename "${file[0]}")")
done
for name in route plain writer; do
    mkdir "$name"
    cp "$here/route.rs" "$root/src/node115-base/src/"{cadence,daily_liner,liner_date,record_writer}.rs "$name/"
    sed 's/#\[inline\]/#[inline(always)]/' "$root/src/node115-base/src/liner.rs" >"$name/liner.rs"
    flags=("${common[@]}" -L "dependency=$out/$name")
    rustc "${flags[@]}" --crate-type=rlib -Ccodegen-units=4 --crate-name node115_rocksdb_checkpoint \
      "$root/src/node115-db/rocksdb-checkpoint/lib.rs" -o "$name/libnode115_rocksdb_checkpoint.rlib"
    flags+=(--extern "node115_rocksdb_checkpoint=$name/libnode115_rocksdb_checkpoint.rlib")
    units=2
    if [[ "$name" == route ]]; then
        sed -i '/black_box(drop_in_place::<DailyLiner/i\    black_box(drop_in_place::<record_writer::RecordWriter> as *const ());' "$name/route.rs"
    elif [[ "$name" == writer ]]; then
        units=3
        flags+=(-Cllvm-args=-import-instr-limit=0)
    fi
    rustc "${flags[@]}" --crate-name use_routes -Ccodegen-units="$units" -Clto=thin \
        -Clinker=/usr/bin/true -Csave-temps "$name/route.rs" --out-dir "$name"
    echo "$name $(find "$name" -name '*.o' | wc -l) objects"
done
