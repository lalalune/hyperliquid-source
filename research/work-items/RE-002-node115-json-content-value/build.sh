#!/usr/bin/env bash
# build.sh WORKDIR : compile the probe once per row of configs.tsv and keep the objects. Nothing is run.
set -euo pipefail
export CARGO_BUILD_JOBS=5 CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps"
p=$(cd "$(dirname "$0")" && pwd)
sha256sum -c --quiet "$p/inputs.sha256"
mkdir -p "$1"
w=$(cd "$1" && pwd)
while IFS=$'\t' read -r id n drivers; do
    [ "$id" != build ] || continue
    d=$w/src-$id
    mkdir "$d" "$d/src" "$w/$id"
    sed "s@\"SRC@\"$PWD/src@" "$p/harness/probe.toml" > "$d/Cargo.toml"
    cp "$p/harness/probe.lock" "$d/Cargo.lock"
    python3 -B "$p/main.py" "$drivers" > "$d/src/main.rs"
    cargo +1.95.0 build --release --offline --locked --manifest-path "$d/Cargo.toml" --target-dir "$d/target" \
        --config "profile.release.package.cr.codegen-units=$n" 2> "$d/log" || { tail -20 "$d/log"; exit 1; }
    cp "$d"/target/release/deps/cr-*.rcgu.o "$w/$id/"
    rm -rf "$d/target"
done < "$p/configs.tsv"
