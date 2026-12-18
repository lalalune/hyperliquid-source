#!/usr/bin/env bash
set -eu
if [[ ${2:-} == map ]]; then
    p=research/work-items/RE-001-node115-foundation-small-map-json-wave4
    out=$1
    mkdir "$out"
    cp -r "$p"/{Cargo.toml,Cargo.lock,src,pairs,models.rs} "$out/"
    sed -i -e "s|\.\./\.\./\.\./src/|$PWD/src/|g" -e "s|\.\./RE-002|$PWD/research/work-items/RE-002|" "$out/Cargo.toml"
    sed -i -e "s|\.\./\.\./RE-002|$PWD/research/work-items/RE-002|" "$out/pairs/Cargo.toml"
    sed -i '/^models! {/a\    m_priority: std::net::Ipv4Addr, usize;' "$out/models.rs"
    RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet -j4 --target-dir "$out/target" --features drop_by_reference -- -Csave-temps -Clinker=true
    exit 0
fi
p=research/work-items/RE-002-node115-elf-json-struct-readers
out=$1
mkdir "$out"
cp -r "$p"/{Cargo.toml,Cargo.lock,src} "$out/"
sed -i -e "s|\.\./\.\./\.\./src/|$PWD/src/|g" -e "s|\.\./RE-002|$PWD/research/work-items/RE-002|" "$out/Cargo.toml"
sed -i '/^    at_52615c0::/i\    at_5260b00::NodeGossipPriorityConfig;' "$out/src/first.rs"
cat "$(dirname "$0")/priority.rs" >>"$out/src/first.rs"
RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0 cargo +1.95.0 rustc --manifest-path "$out/Cargo.toml" --offline --locked --release --quiet -j5 --target-dir "$out/target" -- -Csave-temps -Clinker=true
if [[ ${2:-} == test ]]; then
    cat "$(dirname "$0")/tests.rs" >> "$out/src/first.rs"
    cargo +1.95.0 test --manifest-path "$out/Cargo.toml" --offline --locked -j5 priority_tests
fi
