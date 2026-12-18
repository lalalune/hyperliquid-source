#!/bin/bash
set -eu
out=$1
src=research/work-items/RE-001-node115-foundation-latency-status
test ! -e "$out"
mkdir -p "$out"/{home,matched,control}
CARGO_HOME="$out/home" RUSTFLAGS=-Csymbol-mangling-version=v0 cargo +1.95.0 build --offline --locked --release -j4 --manifest-path "$src/Cargo.toml" --target-dir "$out/out"
dep="$out/out/release/deps"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Cllvm-args=-threads=3 -L dependency="$dep" --crate-type=staticlib -Ccodegen-units=4)
for name in base chrono anyhow; do
    lib=("$dep"/lib"$name"-*.rlib)
    flags+=(--extern "$name=${lib[0]}")
done
cp "$(dirname "$0")/ctor.rs" "$out/matched/ctor.rs"
sed 's/Duration::seconds(180)/Duration::seconds(181)/' "$out/matched/ctor.rs" > "$out/control/ctor.rs"
for mode in matched control; do
    rustc +1.95.0 "${flags[@]}" --out-dir "$out/$mode" "$out/$mode/ctor.rs"
done
