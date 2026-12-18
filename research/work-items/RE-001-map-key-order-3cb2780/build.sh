#!/usr/bin/env bash
# Run at the root. Use a new directory for each independent compilation.
set -euo pipefail
out=work/"${1:?new build name}"
mkdir "$out"
base=research/work-items/RE-002-node115-elf-json-small-map
mkdir "$out/model"
cp -R "$base"/{Cargo.toml,Cargo.lock,src,pairs,small_map} "$out/model/"
cp "$(dirname "$0")/${2:-models.rs}" "$out/model/models.rs"
sed -i "s/windows(2).any(|w| w\[0\].0 == w\[1\].0)/array_windows().any(|[a, b]| a.0 == b.0)/" "$out/model/small_map/src/build.rs"
cat research/work-items/RE-001-map-ordered-key-3cb83a0/ordered.rs >> "$out/model/pairs/src/lib.rs"
cat "$(dirname "$0")/value.rs" >> "$out/model/pairs/src/lib.rs"
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 rustc --manifest-path "$out/model/Cargo.toml" --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$out/target" -- -Csave-temps -Clinker=true
mkdir "$out/objects"
for obj in "$out"/target/x86_64-unknown-linux-gnu/release/deps/json_small_map-*.rcgu.o; do
    [[ "$obj" == *no-opt* ]] || cp "$obj" "$out/objects/"
done
