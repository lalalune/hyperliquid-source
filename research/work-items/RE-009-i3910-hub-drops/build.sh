#!/usr/bin/env bash
# Run from the repository root on Linux x86-64. Scratch must be a fresh path.
set -euo pipefail
packet="$PWD/research/work-items/RE-009-i3910-hub-drops"
work=${1:?provide a fresh scratch directory}
mkdir "$work"
work=$(cd "$work" && pwd)
mkdir -p "$work/project/research/work-items"
ln -s "$PWD/src" "$work/project/src"
for item in RE-009-i3910-{b,evm}-hub-owners RE-009-node115-owned-dir-lifetime; do
    cp -RL "research/work-items/$item" "$work/project/research/work-items/"
done
cd "$work/project"
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1 CC=gcc-13
export RUSTFLAGS="-C link-arg=-Wl,--emit-relocs -C save-temps -C link-arg=-Wl,--threads=1"
out="$work/build"
mkdir -p "$out"
out=$(cd "$out" && pwd)
rustc +1.95.0 -vV
cargo +1.95.0 -V
for project in b evm;do
    d=research/work-items/RE-009-i3910-$project-hub-owners
    sha256sum "$d"/{main.rs,lib.rs,Cargo.toml,Cargo.lock,owner/owner.rs}
    cargo +1.95.0 metadata --format-version 1 --offline --manifest-path "$d/Cargo.toml" > "$out/$project-metadata.json"
    sha256sum "$d/Cargo.lock"
    cargo +1.95.0 build --release --offline -j1 --locked --manifest-path "$d/Cargo.toml" --target-dir "$out"
done
python3 -B "$packet/capture.py" "$out/release/deps" > "$work/owner.json"
cd "$packet/../../.."
python3 -B "$packet/replay.py" --owner "$work/owner.json"
