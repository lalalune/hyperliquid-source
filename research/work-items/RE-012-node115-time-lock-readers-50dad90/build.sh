#!/bin/bash
# Use the locked MIT reader workspace with separate record and flag specializations.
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
if [[ ${2:-} == flag ]]; then
    cp "$here/flag.rs" "$out/reload/src/lib.rs"
    sed -i '0,/inline(never)/s//inline(always)/' "$out/model/src/lib.rs"
    sed -i 's/T::deserialize/decode_value/' "$out/model/src/lib.rs"
    cp "$here/visibility.sh" "$out/visibility.sh"
    chmod +x "$out/visibility.sh"
    if [[ ${3:-} != default ]]; then
        export RUSTC_BOOTSTRAP=1 RUSTC_WRAPPER="$PWD/$out/visibility.sh"
    fi
    cat "$here/optional.rs" >> "$out/model/src/lib.rs"
else
    cp "$here/record.rs" "$out/reload/src/lib.rs"
fi
CARGO_TARGET_DIR="$out/target" RUSTFLAGS='-Csave-temps -Clink-arg=-Wl,--emit-relocs' \
    cargo +1.95.0 build --manifest-path "$out/Cargo.toml" --offline --locked --release -j5
