#!/usr/bin/env bash
# Run from the repository root. The output path must be new.
set -euo pipefail
test "$#" -ge 1 && test "$#" -le 2
mode=${2:-portable}
[[ "$mode" == portable || "$mode" == all ]]
out=$(realpath -m "$1")
test ! -e "$out"
mkdir -p "$out"
p=$(cd "$(dirname "$0")" && pwd)
old=research/work-items/RE-009-i3910-constructor-order
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
export PYTHONDONTWRITEBYTECODE=1 TMPDIR="$out"
unset RUSTC_BOOTSTRAP CARGO_ENCODED_RUSTFLAGS RUSTFLAGS RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
rustc +1.95.0 -Vv
cargo +1.95.0 -V
sha256sum -c "$p/inputs.sha256"
python3 -B "$p/generate.py" "$old/typed.rs" src/node115-db/archive-block/index.rs "$out/split"
python3 -B "$p/perturb.py" "$out/split" "$out/controls"
(cd "$out" && sha256sum -c "$p/sources.sha256")

prepare_model() {
    local d=$1 h
    python3 -B research/work-items/RE-009-i3910-shard-placement/route.py "$d/model"
    h="$d/model/research/work-items/RE-009-node115-storage-shard-router-byte-matches"
    CARGO_TARGET_DIR="$d/deps" cargo +1.95.0 metadata --offline --manifest-path "$h/Cargo.toml" \
        --format-version=1 >"$d/metadata.json"
    echo "01031438a47de5c7eaab6678592e415df14d28dd42dba9a28cebb7dcd3863c3d  $h/Cargo.lock" | sha256sum -c -
}
build_dependencies() {
    local d=$1 target=$2 h
    h="$d/model/research/work-items/RE-009-node115-storage-shard-router-byte-matches"
    mkdir -p "$target"
    CARGO_TARGET_DIR="$target/deps" cargo +1.95.0 build -vv --locked -j1 --offline --release --lib \
        --manifest-path "$h/Cargo.toml" >"$target/dependencies.log" 2>&1 || {
        tail -80 "$target/dependencies.log"
        return 1
    }
    tail -1 "$target/dependencies.log"
}
prepare_model "$out/second"
build_dependencies "$out/second" "$out/second"

if [[ "$mode" == all ]]; then
    prepare_model "$out/fresh"
    build_dependencies "$out/fresh" "$out/fresh"
    build_dependencies "$out/fresh" "$out/clean"
    python3 -B "$p/commands.py" capture "$out/clean/dependencies.log" "$out/fresh/model" \
        "$out/clean/deps" "$out/local-cargo-rustc.json"
    dep="$out/fresh/deps"
    cp -r "$out/split" "$out/second/"
    python3 -B "$p/perturb.py" "$out/second/split" "$out/clean/controls"
    for case in shared reverse private v0; do
        bash "$p/libraries.sh" "$dep" "$out/split" "$out/result/$case" "$case"
        if [[ "$case" != reverse ]]; then
            CLIENT_UNITS=1 bash "$p/libraries.sh" "$dep" "$out/split" "$out/result/$case-single" "$case"
        fi
    done
    for case in shared private rlib private-rlib private-v0 private-reverse; do
        bash "$p/binary.sh" "$dep" "$out/split" "$out/result/$case-bin" "$case"
    done
    for case in erased writer writer-erased cut; do
        bash "$p/binary.sh" "$dep" "$out/controls/$case" "$out/result/$case-bin" private
    done
    for case in private private-reverse; do
        bash "$p/binary.sh" "$out/second/deps" "$out/second/split" "$out/second/$case-bin" "$case"
    done
    for case in writer writer-erased; do
        bash "$p/binary.sh" "$out/clean/deps" "$out/clean/controls/$case" "$out/clean/$case-bin" private
    done
    python3 -B "$p/collect.py" "$out"
    python3 -B "$p/layout.py" "$out/links.json"
fi

# Independent reproduction of the captured Cargo identities in a new tree.
python3 -B "$p/commands.py" replay "$out/second/model" "$out/second/deps" "$out/portable/deps"
for case in writer-erased writer; do
    bash "$p/binary.sh" "$out/portable/deps" "$out/controls/$case" "$out/portable/$case-bin" private
done
python3 -B "$p/portable.py" "$out/portable"
