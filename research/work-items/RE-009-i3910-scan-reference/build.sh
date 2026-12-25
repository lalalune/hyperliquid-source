#!/usr/bin/env bash
# From repository root. Only the Rust compiler, its build scripts and the linker run.
set -euo pipefail
w=research/work-items
p=$w/RE-009-i3910-scan-reference
prior=$w/RE-009-i3910-archive-scan
name=${1:?supply a fresh name below work/}
[[ -n "$name" && $name != */* ]]
out="$PWD/work/$name"
mkdir -p work
mkdir "$out"
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
unset CARGO_ENCODED_RUSTFLAGS RUSTFLAGS ROCKSDB_LIB_DIR SNAPPY_LIB_DIR ROCKSDB_STATIC SNAPPY_STATIC
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
rustc +1.95.0 -vV
cargo +1.95.0 --version
g++ --version | head -1
python3 -B "$p/stage.py" "$out"

# Reuse the two native archives from a vendored checkpoint build, or build
# them offline under this private name. Neither executable is launched.
if [[ -z "${NATIVE_DIR:-}" ]]; then
    CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$out/native-target" \
        cargo +1.95.0 build -j1 --locked --offline --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml
    dirs=("$out"/native-target/debug/build/librocksdb-sys-*/out/librocksdb.a)
    test "${#dirs[@]}" = 1
    NATIVE_DIR=${dirs[0]%/*}
fi
native=$(realpath "$NATIVE_DIR")
sha256sum "$native"/lib{rocksdb,snappy}.a

# Rust dependencies use the repository's bindings-only librocksdb-sys.
# The shared object links the actual C++ implementation and forbids unresolved references.
mkdir -p "$out/deps/src"
cp -r "$w/RE-009-node115-db-table-delete/"{Cargo.toml,Cargo.lock,rocks-sys} "$out/deps/"
echo 'fn main() {}' > "$out/deps/src/main.rs"
cargo +1.95.0 update --offline --manifest-path "$out/deps/Cargo.toml" -p bytes --precise 1.11.1
(cd "$out/deps" && echo '9f8c7118d58cf21f1f81acafa6e44affa97c7717786addbed5e0eab4b6240057  Cargo.lock' | sha256sum -c -)
rocks=("${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/rocksdb-0.21.0)
test "${#rocks[@]}" = 1 && test -f "${rocks[0]}/src/db_iterator.rs"
CARGO_TARGET_DIR="$out/target" RUSTFLAGS="--remap-path-prefix=${rocks[0]}=/home/ubuntu/hl/code_Mainnet/z_vendor/rocksdb" \
    cargo +1.95.0 build -j1 --release --locked --offline --manifest-path "$out/deps/Cargo.toml" \
    -p rocksdb -p tikv-jemallocator -p base64@0.20.0 -p alloy-primitives -p serde -p rmp-serde
d="$out/target/release/deps"
rlib() {
    local files=("$d"/lib"$1"-*.rlib)
    test "${#files[@]}" = 1
    test -f "${files[0]}"
    echo "${files[0]}"
}
flags=(+1.95.0 -Copt-level=3 -Coverflow-checks=yes --edition 2021 -L "dependency=$d")
rocksdb=(--extern "rocksdb=$(rlib rocksdb)")
alloy=(--extern "alloy_primitives=$(rlib alloy_primitives)")
jem=(--extern "tikv_jemallocator=$(rlib tikv_jemallocator)")
ldpath=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin/gcc-ld
"$ldpath/ld.lld" --version

shared() {
    local dest="$1" root
    shift
    local args=()
    for root in "$@"; do args+=("-Wl,-u,$root"); done
    g++ -B"$ldpath" -fuse-ld=lld -shared -Wl,-z,defs,-Bsymbolic,--threads=1,--gc-sections,--no-relax \
        "-Wl,-Map=$dest/link.map" "${args[@]}" "$dest/probe.a" "$native"/lib{rocksdb,snappy}.a \
        -l:liblz4.so.1 -l:libzstd.so.1 -l:libbz2.so.1.0 -lz -lm -lpthread -ldl -o "$dest/probe"
    (
        cd "$dest"
        mapfile -t names < <(ar t probe.a | grep -E '^probe\.(probe|lib[a-z_0-9]+\.|rocksdb|alloc|core|std-|rmp_serde|alloy_primitives).*rcgu\.o$')
        test "${#names[@]}" -gt 4
        ar x probe.a "${names[@]}"
        sha256sum probe.a probe
    )
}

rustc "${flags[@]}" "${rocksdb[@]}" -Clto=thin --crate-type rlib --crate-name table \
    "$out/entries/table.rs" -o "$out/entries/libtable.rlib"
tracker() {
    local dest="$out/$1" units="$2"
    shift 2
    mkdir "$dest"
    rustc "${flags[@]}" "${rocksdb[@]}" "${jem[@]}" -Clto=thin -Ccodegen-units="$units" \
        --crate-type staticlib --crate-name probe --extern "table=$out/entries/libtable.rlib" "$@" \
        "$out/entries/count.rs" -o "$dest/probe.a"
    shared "$dest" slot_a hash_a address_a
}
slot() {
    local src="$out/$1" dest="$out/$2"
    mkdir "$dest"
    rustc "${flags[@]}" "${alloy[@]}" -Ccodegen-units=16 --crate-type rlib --crate-name rows18 \
        "$src/rows.rs" -o "$src/librows18.rlib"
    rustc "${flags[@]}" "${rocksdb[@]}" "${jem[@]}" "${alloy[@]}" --extern "base64=$(rlib base64)" \
        --extern "serde=$(rlib serde)" --extern "rmp_serde=$(rlib rmp_serde)" -Clto=thin \
        -Cllvm-args=-inline-cold-callsite-threshold=60 -Ccodegen-units=8 --crate-type staticlib \
        --crate-name probe --extern "rows18=$src/librows18.rlib" "$src/main.rs" -o "$dest/probe.a"
    shared "$dest" main
}
tracker tracker 5
tracker four 4
tracker threshold 5 --cfg ctl_threshold
slot tuple slot
slot no-reserve push
slot no-wide narrow

# A separate link uses the native archive reader and its own locked graph.
mkdir "$out/archive"
(
    cd "$out/tree"
    export CARGO_TARGET_DIR="$out/archive-target"
    export ROCKSDB_LIB_DIR="$native" SNAPPY_LIB_DIR="$native" ROCKSDB_STATIC=1 SNAPPY_STATIC=1
    cargo +1.95.0 rustc -j1 --locked --offline --release --manifest-path "$prior/Cargo.toml" \
        --config profile.release.package.node115-archive-block.codegen-units=32 \
        --config profile.release.package.node115-archive-block.opt-level=3 -- \
        -Copt-level=2 -Csave-temps -Clink-arg=-Wl,--threads=1 "-Clink-arg=-Wl,-Map=$out/archive/link.map" \
        -Clink-arg=-lstdc++
)
cp "$out/archive-target/release/archive-scan" "$out/archive/probe"
sha256sum "$out/archive/probe"
python3 -B - "$out/archive" <<'PY'
from pathlib import Path
import re
import sys
folder = Path(sys.argv[1])
members = {Path(m[1]) for line in (folder / 'link.map').read_text().splitlines()
           if (m := re.search(r'\s(/\S+\.rcgu\.o):\(', line))}
if not members or any(not path.is_file() for path in members):
    raise ValueError('archive linker inputs')
for i, member in enumerate(sorted(members)):
    (folder / f'group.{i:04d}.o').symlink_to(member)
print('Archive link inputs', len(members))
PY
