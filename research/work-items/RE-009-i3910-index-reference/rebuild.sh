#!/bin/bash
# Build only. The links have unresolved native imports. Do not run them.
set -euo pipefail
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
unset CARGO_ENCODED_RUSTFLAGS
root=$PWD
packet=$(cd "$(dirname "$0")" && pwd)
mkdir "${1:?supply a fresh scratch directory}"
work=$(cd "$1" && pwd)
r=research/work-items
rustc +1.95.0 -Vv
b=$(rustc +1.95.0 --print sysroot)/lib/rustlib/x86_64-unknown-linux-gnu/bin
"$b/opt" --version
"$b/llc" --version | sed -n '1,5p'
"$b/rust-lld" -flavor gnu --version
sha256sum "$packet"/{compile,rebuild}.sh src/node115-db/archive-block/{lib,wire,index,reader,stored}.rs \
    "$r"/RE-009-i3910-decode-reference/{probe,admission,tags}.rs \
    "$r/RE-009-node115-point-reader-shape/point-match.patch" "$r/RE-009-i3910-archive-number/lookup.patch" \
    "$r/RE-009-node115-archive-index-read/probe.rs" src/node115-db/vendor/base64-0.20.0/src/encode.rs

# Use the same dependency graph as RE-009-i3910-value-drops. Keep any lock refresh in scratch.
if [[ -z ${NATIVE_DEPS:-} ]]; then
    v="$r/RE-009-node115-archive-value-ownership"
    j="$r/RE-009-node115-archive-joins"
    mkdir -p "$work/graph/$v" "$work/graph/$j"
    cp "$v"/Cargo.{toml,lock} "$work/graph/$v/"
    cp "$j/probe.rs" "$work/graph/$j/"
    ln -s "$root/src" "$work/graph/src"
    cd "$work/graph"
    cargo +1.95.0 metadata --offline --manifest-path "$v/Cargo.toml" --format-version 1 >/dev/null
    sha256sum "$v"/Cargo.{toml,lock}
    export CARGO_TARGET_DIR="$work/cargo"
    export ROCKSDB_LIB_DIR="$CARGO_TARGET_DIR/lib" ROCKSDB_STATIC=1
    export SNAPPY_LIB_DIR="$ROCKSDB_LIB_DIR" SNAPPY_STATIC=1
    mkdir -p "$ROCKSDB_LIB_DIR"
    ar rcs "$ROCKSDB_LIB_DIR/librocksdb.a"
    ar rcs "$SNAPPY_LIB_DIR/libsnappy.a"
    export RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all"
    cargo +1.95.0 build --offline --locked --release --bin block-join --manifest-path "$v/Cargo.toml"
    cd "$root"
    NATIVE_DEPS="$CARGO_TARGET_DIR/release/deps"
fi
deps=$(cd "$NATIVE_DEPS" && pwd)
(
    cd "$deps"
    sha256sum lib{anyhow,alloy_consensus,alloy_eips,alloy_primitives,alloy_serde,base64,bytes,node115_base,node115_db,node115_rocksdb_checkpoint,once_cell,rmp_serde,rocksdb,serde,serde_json,tikv_jemallocator}-*.rlib
)

for mode in native omitted siblings; do
    echo "Build $mode"
    dir="$work/$mode"
    original="$dir/compiler"
    mkdir -p "$dir/objects"
    bash "$packet/compile.sh" "$deps" "$original" "$mode"
    if [[ $mode == siblings ]]; then
        cp "$original"/index_root*.o "$dir/objects/"
        cp "$original/index_root" "$dir/"
        continue
    fi
    # Select the unit by defined symbol alone. Re-run LLVM on its whole post-import bitcode.
    selected=()
    for obj in "$original"/index_root.admission.*.rcgu.o.rcgu.o; do
        if nm -C --defined-only "$obj" | grep -F 'admission::reader::BlockReader::point' >/dev/null; then
            selected+=("$obj")
        fi
    done
    [[ ${#selected[@]} == 1 ]]
    unit=$(basename "${selected[0]}")
    (
        cd "$original"
        sha256sum "$unit" "${unit%.o}.thin-lto-after-import.bc"
        "$b/opt" -passes='thinlto<O2>' -inline-threshold=250 -o ../reader.bc "${unit%.o}.thin-lto-after-import.bc"
        "$b/llc" -filetype=obj -O3 -relocation-model=pic -function-sections -data-sections \
            -x86-relax-relocations=false -trap-unreachable -no-trap-after-noreturn \
            -o ../reader.o ../reader.bc
        mkdir ../relink
        tar xf link.tar -C ../relink
    )
    (
        cd "$dir/relink/link"
        rep=$(dirname "$(grep -F 'index_root.admission.' response.txt | sed -n '1p')")
        "$b/rust-lld" -flavor gnu @response.txt
        cmp index_root "$original/index_root"
        echo "Exact original LLD replay"
        cmp "$rep/$unit" "$original/$unit"
        cp "$dir/reader.o" "$rep/$unit"
        "$b/rust-lld" -flavor gnu @response.txt
        sha256sum "$rep/$unit" index_root
        cp index_root "$dir/"
        cp "$rep"/index_root*.o "$dir/objects/"
    )
done
python3 -B "$packet/capture.py" "$work/proof" native="$work/native" omitted="$work/omitted" siblings="$work/siblings"
python3 -B "$packet/replay.py" "$work/proof"
