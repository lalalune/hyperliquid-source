#!/bin/bash
# Use the locked MIT reader workspace with separate gossip and replay specializations.
set -eu
here=$(dirname "$0")
root=research/work-items/RE-012-node115-ip-config-reader
out=$1
mkdir "$out"
cp -r "$root"/{Cargo.lock,Cargo.toml,src,model,boundary,reload} "$out/"
sed -i "s#\.\./\.\./\.\./src/#$PWD/src/#g" "$out/Cargo.toml"
sed -i "s#\.\./\.\./\.\./\.\./src/#$PWD/src/#g" "$out"/*/Cargo.toml
if [[ ${2:-} != no-depth ]]; then
    sed -i 's/"raw_value"/"raw_value", "unbounded_depth"/' "$out/model/Cargo.toml"
fi
if [[ ${2:-} == replay ]]; then
    cp "$here/cold.rs" "$out/reload/src/lib.rs"
    sed -i '0,/inline(never)/s//inline(always)/' "$out/model/src/lib.rs"
    cat "$here/optional.rs" >> "$out/model/src/lib.rs"
else
    cp "$here/config.rs" "$out/reload/src/lib.rs"
fi
CARGO_TARGET_DIR="$out/target" RUSTFLAGS='-Csave-temps -Clink-arg=-Wl,--emit-relocs' \
    cargo +1.95.0 build --manifest-path "$out/Cargo.toml" --offline --locked --release -j5
