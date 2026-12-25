#!/bin/bash
set -eu
p=$(dirname "$0")
cargo +1.95.0 build --release --offline --locked -j2 --manifest-path "$p/../RE-001-i3925-vaults-error-drop/Cargo.toml" --target-dir "$1"
d=$1/release/deps
args=()
for lib in anyhow bytes serde_json rmp_serde tikv_jemallocator; do
    files=("$d"/lib"$lib"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$lib=${files[0]}")
done
for obj in first repeat; do
    rustc +1.95.0 --edition=2024 -Ccodegen-units=1 -Copt-level=3 -Coverflow-checks=yes \
        -L dependency="$d" "${args[@]}" --emit=obj -o "$1/$obj.o" "$p/placement.rs"
done
cmp "$1/first.o" "$1/repeat.o"
