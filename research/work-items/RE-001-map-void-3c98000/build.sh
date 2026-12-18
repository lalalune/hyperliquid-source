#!/usr/bin/env bash
# Run at the root. Use a new directory for each independent compilation.
set -euo pipefail
out=work/"${1:?new build name}"
mkdir "$out"
base=research/work-items/RE-002-node115-elf-json-small-map
mkdir "$out/model"
cp -R "$base"/{Cargo.toml,Cargo.lock,src,pairs,small_map} "$out/model/"
cp "$(dirname "$0")/${2:-models.rs}" "$out/model/models.rs"
cat "$(dirname "$0")/value.rs" >> "$out/model/pairs/src/lib.rs"
sed -i "/^            keep();/a\            black_box(<Void as Deserialize>::deserialize::<&mut Reader> as *const ());" "$out/model/src/main.rs"
export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=8 CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=1 RUSTFLAGS="-Csymbol-mangling-version=v0"
cargo +1.95.0 rustc --manifest-path "$out/model/Cargo.toml" --offline --locked --release \
    --target x86_64-unknown-linux-gnu --target-dir "$out/target" -- -Csave-temps -Clinker=true
mkdir "$out/objects"
for obj in "$out"/target/x86_64-unknown-linux-gnu/release/deps/json_small_map-*.rcgu.o; do
    [[ "$obj" == *no-opt* ]] || cp "$obj" "$out/objects/"
done
# Exercise the independent crate with the system allocator in a separate test target.
cp "$(dirname "$0")/tests.rs" "$out/model/src/lib.rs"
cargo +1.95.0 test --offline --locked --manifest-path "$out/model/Cargo.toml" --lib \
    --target x86_64-unknown-linux-gnu --target-dir "$out/test"
