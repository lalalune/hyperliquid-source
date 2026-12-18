#!/bin/bash
set -eu
out=$1
test ! -e "$out"
mkdir -p "$out"/{home,primary,solo}
src=research/work-items/RE-001-node115-foundation-latency-status
CARGO_HOME="$out/home" RUSTFLAGS=-Csymbol-mangling-version=v0 cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$src/Cargo.toml" --target-dir "$out/out"
dep="$out/out/release/deps"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -Clto=thin -Csave-temps -L dependency="$dep")
for name in base chrono tikv_jemallocator; do
    lib=("$dep"/lib"$name"-*.rlib)
    flags+=(--extern "$name=${lib[0]}")
done
cp "$(dirname "$0")/record.rs" "$out/primary/"
sed 's/, step as [*]const ()//; /^fn step/i #[allow(dead_code)]' "$out/primary/record.rs" > "$out/solo/record.rs"
for run in primary solo; do
    rustc +1.95.0 "${flags[@]}" --out-dir "$out/$run" "$out/$run/record.rs"
done
