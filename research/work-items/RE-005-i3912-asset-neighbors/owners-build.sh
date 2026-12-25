#!/usr/bin/env bash
# Build the two extra static ownership models. No captured code or probe is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
mkdir "$1"
out=$(cd "$1" && pwd)
mkdir "$out/participants" "$out/name"
mirror="$here/../RE-010-i3919-exchange-side-clone/probe/base/src/lib.rs"
manifest="$here/../RE-010-node115-approve-agent-entry/probe/Cargo.toml"
cargo +1.95.0 build --manifest-path "$manifest" --offline --locked --release -j1 \
    --target-dir "$out/deps" -p support > "$out/build.log" 2>&1 || { tail -35 "$out/build.log"; exit 1; }
deps="$out/deps/release/deps"
common=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes)
for crate in base side_base; do
    rustc +1.95.0 "${common[@]}" --crate-name "$crate" --crate-type=rlib -Cembed-bitcode=yes --out-dir "$out" "$mirror"
done
cd "$here"
probe=(--crate-type=cdylib -Clto=thin -Csave-temps -Clinker=true)
rustc +1.95.0 "${common[@]}" "${probe[@]}" --crate-name names -Ccodegen-units=1 \
    -L "dependency=$deps" --extern side_base="$out/libside_base.rlib" \
    --extern chrono="$(echo "$deps"/libchrono-*.rlib)" --extern support="$(echo "$deps"/libsupport-*.rlib)" \
    --out-dir "$out/name" name.rs
rustc +1.95.0 "${common[@]}" "${probe[@]}" --crate-name side -Ccodegen-units=2 \
    -Cno-vectorize-slp --extern base="$out/libbase.rlib" --out-dir "$out/participants" participants.rs
