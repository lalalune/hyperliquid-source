#!/usr/bin/env bash
# Rebuilds in a new directory and never runs the linked probes.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(cd "$here/.." && pwd)
scratch=${1:?pass a fresh scratch directory}
mkdir "$scratch"
scratch=$(cd "$scratch" && pwd)
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1 CARGO_NET_OFFLINE=true
export RUSTUP_TOOLCHAIN=1.95.0 RUSTFLAGS=-Csave-temps PYTHONDONTWRITEBYTECODE=1
export CARGO_TARGET_DIR="$scratch/build"
cp -R "$work"/RE-009-node115-abci-collection-state-writers/probe "$scratch/probe"
cp "$here"/{book,main}.rs "$scratch/"
cd "$scratch"
rustc +1.95.0 -vV
cargo +1.95.0 build --locked --release --offline -j1 --manifest-path probe/Cargo.toml
deps=$CARGO_TARGET_DIR/release/deps
mkdir original
ln "$deps"/app-*.rcgu.o original/
python3 -B "$here/compiler.py" original "$work" >objects.json
flags=(+1.95.0 --edition=2021 --crate-name app --crate-type bin -Copt-level=3
       -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps -L dependency="$deps")
for pkg in serde serde_json anyhow tikv_jemallocator fu; do
    libs=("$deps"/lib"$pkg"-*.rlib)
    test "${#libs[@]}" = 1 && test -f "${libs[0]}"
    flags+=(--extern "$pkg=${libs[0]}")
done
for mode in typed layout; do
    extra=()
    if [[ $mode == layout ]]; then extra+=(--cfg layout_only); fi
    mkdir "$mode"
    rustc "${flags[@]}" "${extra[@]}" --out-dir "$mode" main.rs
    mkdir "$mode/own"
    ln "$mode"/app.app*.rcgu.o "$mode/own/"
    python3 -B "$here/compiler.py" "$mode/own" "$work" --typed >"$mode.json"
done
python3 -B "$here/links.py" . >links.json
sha256sum objects.json typed.json layout.json links.json
