#!/usr/bin/env bash
# One job and one fresh dependency tree. Run from repository root.
set -euo pipefail
src=research/work-items/RE-009-i3910-storage-dec24-row-writes
p=$(cd "$src/harness" && pwd)
out=${1:?fresh work/name}
[[ "$out" =~ ^work/[a-zA-Z0-9_-]+$ ]]
mkdir -p work
mkdir "$out"
out=$(cd "$out" && pwd)
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node" | sha256sum -c -
(cd "$src" && sha256sum -c MANIFEST.sha256)
rustc +1.95.0 -Vv
python3 -B -c 'import platform,capstone,elftools; print("Python",platform.python_version(),"Capstone",capstone.__version__,"pyelftools",elftools.__version__)'
for run in a b; do
    mkdir "$out/$run"
    (
        cd "$out/$run"
        export CARGO_HOME="$PWD/home" CARGO_TARGET_DIR="$PWD/t"
        mkdir "$CARGO_HOME"
        RUSTFLAGS="-Csymbol-mangling-version=v0 -Awarnings" cargo +1.95.0 build -j1 --offline \
            --locked --release --quiet --manifest-path "$p/Cargo.toml"
        test ! -e "$CARGO_HOME/registry"
        d=$CARGO_TARGET_DIR/release/deps
        opts=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Awarnings)
        deps=(-L "$d")
        for lib in rmp_serde serde; do
            found=("$d"/lib"$lib"-*.rlib)
            test "${#found[@]}" = 1
            deps+=(--extern "$lib=${found[0]}")
        done
        for lib in table row; do
            rustc +1.95.0 "${opts[@]}" --crate-type=rlib --crate-name="$lib" \
                -Clinker-plugin-lto -Ccodegen-units=16 "${deps[@]}" "$p/$lib/src/lib.rs"
            deps+=(--extern "$lib=$PWD/lib$lib.rlib")
        done
        # Keep the relocatable sections. Never run this stub-linked file.
        rustc +1.95.0 "${opts[@]}" --crate-type=bin --crate-name=app -Clto=thin \
            -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all -L "$PWD" \
            "${deps[@]}" "$p/app/main.rs"
        echo "Compiled sample $run"
    )
done
