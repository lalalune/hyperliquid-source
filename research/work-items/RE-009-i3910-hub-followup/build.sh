#!/usr/bin/env bash
# Invoke from the repository root with a fresh output directory.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
test "${1:-}" != ""
root=$PWD
p=$root/research/work-items/RE-009-i3910-hub-followup
old=$root/research/work-items/RE-009-i3910-hub-reference
mkdir "$1"
work=$(cd "$1" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
export RUSTUP_AUTO_INSTALL=0 PYTHONDONTWRITEBYTECODE=1
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS RUSTC_WORKSPACE_WRAPPER RUSTC_WRAPPER
unset ROCKSDB_STATIC SNAPPY_STATIC ROCKSDB_LIB_DIR SNAPPY_LIB_DIR JEMALLOC_OVERRIDE
echo 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node' | sha256sum -c -
rustc +1.95.0 -vV
cargo +1.95.0 -V
if [[ -z ${NATIVE_LIB_DIR:-} ]]; then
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
export CARGO_TARGET_DIR=$work/target RUSTFLAGS="-C save-temps" CASE=selected
export RUSTC_WRAPPER=$work/wrapper.sh
mkdir -p "$work/results"
for group in evm-hub core-hub; do
    if [[ "$group" == evm-hub ]]; then
        trials=(baseline retalign lmemlxipsccp lmemlinline275 lmem lmemsortpair lmemsortpairzip)
    else
        trials=(baseline siblingcopycgu8 siblingcgu16 siblingcgu16dmod)
    fi
    for trial in "${trials[@]}"; do
        export TRIAL=$trial
        tag=$trial-$group
        project=$work/input-$group
        wi=$project/research/work-items
        mkdir -p "$wi"
        ln -sfn "$root/src" "$project/src"
        python3 -B "$old/project.py" "$wi" selected "$group"
        python3 -B "$p/project_hubs.py" "$wi" "$group" "$trial"
        cat "$p/profile.sh" > "$RUSTC_WRAPPER"
        tail -n +2 "$old/wrapper.sh" >> "$RUSTC_WRAPPER"
        chmod +x "$RUSTC_WRAPPER"
        cd "$project"
        dir=research/work-items/RE-009-node115-$group
        config=()
        weight=()
        if [[ "$group" == core-hub ]]; then
            if [[ "$trial" == baseline ]]; then
                weight=(env PATH="$project/$dir:$PATH" RUSTC_WORKSPACE_WRAPPER=weight.sh)
            else
                dir=research/work-items/RE-009-node115-evm-hub
                units=16
                if [[ "$trial" == siblingcopycgu8 ]]; then units=8; fi
                config=(--config "profile.release.package.evm-hub.codegen-units=$units")
            fi
        fi
        manifest=$dir/Cargo.toml
        echo "Building $tag"
        # Clear only this probe's previous post-LTO temporaries in the private target.
        rm -f "$CARGO_TARGET_DIR"/release/deps/"${group//-/_}"-*.rcgu.o
        cargo +1.95.0 metadata --offline --format-version 1 \
            --manifest-path "$manifest" > "$work/$tag-graph.json"
        sha256sum "$dir/Cargo.lock"
        "${weight[@]}" cargo +1.95.0 rustc --offline --release --locked -j1 \
            --manifest-path "$manifest" "${config[@]}" --bin "$group" -- \
            -C link-arg=-Wl,--emit-relocs -C link-arg=-Wl,--threads=1 \
            -Cllvm-args=-two-entry-phi-node-folding-threshold=0 \
            > "$work/$tag-build.log" 2>&1 || {
                tail -50 "$work/$tag-build.log"
                exit 1
            }
        tail -1 "$work/$tag-build.log"
        python3 -B "$old/capture.py" "$work/target/release" \
            "$work/results/$tag.json" "$trial" "$group"
        cd "$root"
        if [[ "$trial" == "${trials[-1]}" ]]; then
            python3 -B "$p/helper_frames.py" "$work/target/release/$group" \
                "$work/results/$tag.json" "$work/results/frames-$group.json"
        fi
    done
done
python3 -B "$p/verify_hubs.py" --fresh "$work/results" "${@:2}"
