#!/usr/bin/env bash
# From the repository root. Only the independently linked probe runs.
set -euo pipefail
root=$PWD
p=research/work-items/RE-009-i3910-marker-reference
d=${1:?choose a new directory under work}
mode=${2:-natural}
test "$(uname -sm)" = "Linux x86_64"
case "$mode" in
    natural) mkdir "$d";;
    calibrated|untracked) test -d "$d/target";;
    *) exit 2;;
esac
d=$(cd "$d" && pwd)
export RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
export PYTHONDONTWRITEBYTECODE=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
export CARGO_HOME="$d/home" CARGO_TARGET_DIR="$d/target"
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS JEMALLOC_OVERRIDE ROCKSDB_LIB_DIR SNAPPY_LIB_DIR
unset ROCKSDB_STATIC SNAPPY_STATIC
echo "mode=$mode"
printf '%s  %s\n' a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 artifacts/node/115/hl-node | sha256sum -c -
rustc +1.95.0 -vV
cargo +1.95.0 -V
c++ --version | head -1
python3 -B -c 'import sys,numpy,capstone; print("Python",sys.version.split()[0],"NumPy",numpy.__version__,"Capstone",capstone.__version__)'
if [[ "$mode" == natural ]]; then
    if [[ -n "${NATIVE_LIB_DIR:-}" ]]; then
        (cd "$NATIVE_LIB_DIR" && pwd) > "$d/native-dir"
    else
        CARGO_TARGET_DIR="$d/native" CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build \
            --locked --offline --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml \
            > "$d/native.log" 2>&1 || { tail -80 "$d/native.log"; exit 1; }
        libs=("$d"/native/debug/build/librocksdb-sys-*/out/librocksdb.a)
        test "${#libs[@]}" -eq 1
        dirname "${libs[0]}" > "$d/native-dir"
    fi
fi
export ROCKSDB_LIB_DIR="$(cat "$d/native-dir")" SNAPPY_LIB_DIR="$(cat "$d/native-dir")"
export ROCKSDB_STATIC=1 SNAPPY_STATIC=1 RUSTFLAGS="-C save-temps"
(cd "$ROCKSDB_LIB_DIR" && sha256sum librocksdb.a libsnappy.a)
input="$d/$mode"
mkdir "$input"
mkdir -p "$input/$p"
ln -s "$root/src" "$input/src"
for dep in RE-009-i3910-storage-dec24-shell-files RE-009-node115-checkpoint-home-selection RE-009-i3910-copy-file; do
    ln -s "$root/research/work-items/$dep" "$input/research/work-items/$dep"
done
cp -R "$p"/{Cargo.toml,Cargo.lock,fixture.rs,probe.rs,db,base,predicates} "$input/$p/"
features=()
if [[ "$mode" == calibrated ]]; then
    python3 -B "$p/calibrate.py" "$input/$p"
elif [[ "$mode" == untracked ]]; then
    features+=(--features base/untracked)
fi
(
    cd "$input/$p"
    sha256sum Cargo.toml Cargo.lock *.rs base/Cargo.toml predicates/Cargo.toml */src/*.rs
)
(
    cd "$input"
    cargo +1.95.0 build --release --locked --offline --manifest-path "$p/Cargo.toml" "${features[@]}" \
        > "$input/cargo.log" 2>&1 || { tail -80 "$input/cargo.log"; exit 1; }
    tail -1 "$input/cargo.log"
)
binary="$CARGO_TARGET_DIR/release/marker-reference"
(cd "$CARGO_TARGET_DIR/release" && sha256sum marker-reference)
sandbox=$(mktemp -d /tmp/mr.XXXXXXXX)
trap 'rm -rf -- "$sandbox"' EXIT
timeout 120 "$binary" "$sandbox/run" "$sandbox/tmp"
