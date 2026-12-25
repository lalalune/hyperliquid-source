#!/usr/bin/env bash
# Run at the project root. The supplied scratch directory must be fresh.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
p="$PWD/research/work-items/RE-009-i3910-hub-reference"
root=$PWD
work=${1:?give a new scratch path under work/}
mkdir "$work"
work=$(cd "$work" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
export RUSTUP_AUTO_INSTALL=0 PYTHONDONTWRITEBYTECODE=1
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WORKSPACE_WRAPPER RUSTC_WRAPPER
unset ROCKSDB_STATIC SNAPPY_STATIC ROCKSDB_LIB_DIR SNAPPY_LIB_DIR JEMALLOC_OVERRIDE
sha256sum artifacts/node/115/hl-node
rustc +1.95.0 -vV
cargo +1.95.0 -V
if [[ -z ${NATIVE_LIB_DIR:-} ]]; then
    # This manifest uses vendored rocksdb-sys and its checked lock.
    CARGO_PROFILE_DEV_DEBUG=0 cargo +1.95.0 build --offline -j1 --locked \
        --manifest-path src/node115-db/rocksdb-checkpoint/Cargo.toml \
        --target-dir "$work/native-target"
    archives=("$work"/native-target/debug/build/librocksdb-sys-*/out/librocksdb.a)
    test ${#archives[@]} -eq 1
    NATIVE_LIB_DIR=$(dirname "${archives[0]}")
fi
native=$(cd "$NATIVE_LIB_DIR" && pwd)
(cd "$native" && sha256sum librocksdb.a libsnappy.a)
export ROCKSDB_LIB_DIR=$native SNAPPY_LIB_DIR=$native ROCKSDB_STATIC=1 SNAPPY_STATIC=1
export CARGO_TARGET_DIR=$work/target
export RUSTFLAGS="-C save-temps"
cp "$p/wrapper.sh" "$work/"
chmod +x "$work/wrapper.sh"
export RUSTC_WRAPPER=$work/wrapper.sh
mkdir -p "$work/results"
for trial in original selected shifted; do
    export CASE=$trial
    # Each crate sees its own projection of hub-handles.
    for group in evm-open core-hub evm-hub; do
        project=$work/input-$group
        wi=$project/research/work-items
        mkdir -p "$wi"
        ln -sfn "$root/src" "$project/src"
        python3 -B "$p/project.py" "$wi" "$trial" "$group"
        cd "$project"
        dir=research/work-items/RE-009-node115-$group
        manifest=$dir/Cargo.toml
        config=()
        weight=()
        extra=()
        if [[ "$group" != evm-hub ]]; then
            weight=(env PATH="$project/$dir:$PATH" RUSTC_WORKSPACE_WRAPPER=weight.sh)
        fi
        if [[ "$trial" != original ]]; then
            if [[ "$group" == evm-open ]]; then
                config=(--config profile.release.package.evm-open.codegen-units=4)
            else
                extra=(-Cllvm-args=-two-entry-phi-node-folding-threshold=0)
            fi
        fi
        echo "Building $trial $group"
        # Let Cargo add the path dependency on vendored shlex in the private lock.
        cargo +1.95.0 metadata --offline --format-version 1 \
            --manifest-path "$manifest" > "$work/$trial-$group-graph.json"
        sha256sum "$dir/Cargo.lock"
        "${weight[@]}" cargo +1.95.0 rustc --offline --release --locked -j1 \
            --manifest-path "$manifest" "${config[@]}" --bin "$group" -- \
            -C link-arg=-Wl,--emit-relocs -C link-arg=-Wl,--threads=1 "${extra[@]}" \
            > "$work/$trial-$group-build.log" 2>&1 || {
                tail -50 "$work/$trial-$group-build.log"
                exit 1
            }
        tail -1 "$work/$trial-$group-build.log"
        python3 -B "$p/capture.py" "$work/target/release" \
            "$work/results/$trial-$group.json" "$trial" "$group"
        cd "$root"
    done
done
python3 -B "$p/replay.py" --fresh "$work/results"

