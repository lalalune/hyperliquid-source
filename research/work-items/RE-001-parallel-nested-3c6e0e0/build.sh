#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
root=work/${1:?fresh build name}
mkdir "$root"
probe=research/work-items/RE-001-i3912-l1map-par-dedup/probe
export CARGO_TARGET_DIR="$root/target"
RUSTFLAGS='-Cembed-bitcode=yes -Csymbol-mangling-version=v0' cargo +1.95.0 build \
    --release --offline --locked --manifest-path "$probe/Cargo.toml" -p rayon -j 4
deps="$root/target/release/deps"
rayon=("$deps"/librayon-*.rlib)
test "${#rayon[@]}" = 1
for variant in split flat; do
    out="$root/$variant"
    mkdir "$out"
    flags=(--edition=2021 -O --target x86_64-unknown-linux-gnu -Ccodegen-units=8
           -Csymbol-mangling-version=v0 -Coverflow-checks=yes --out-dir "$out"
           -Cembed-bitcode=yes -L dependency="$deps")
    rustc +1.95.0 "${flags[@]}" --crate-name state --crate-type rlib --cfg "$variant" \
        --extern rayon="${rayon[0]}" "$p/lib.rs"
    rustc +1.95.0 "${flags[@]}" --crate-name driver --crate-type bin -Csave-temps -Clto=thin \
        -Clinker=true --extern state="$out/libstate.rlib" "$p/driver.rs"
done
