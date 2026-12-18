#!/usr/bin/env bash
set -eu
d="$PWD/work/$1"
p=research/work-items/RE-008-alt-state-type-decoders/harness/artifacts
mkdir "$d"
cp -r "$p"/{Cargo.toml,Cargo.lock,l,b} "$d/"
sed -i "s|\.\./\.\./\.\./\.\./\.\./|$PWD/|g" "$d/Cargo.toml"
cp "$(dirname "$0")/probe.rs" "$d/l/src/lib.rs"
cat >"$d/b/src/main.rs" <<'RS'
fn main() {
    std::hint::black_box(node_artifacts::read as *const ());
    std::hint::black_box(rmp_serde::from_slice::<node_artifacts::Sequence> as *const ());
}
RS
export RUSTFLAGS="-Csymbol-mangling-version=v0" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --offline --locked --release -j2 --manifest-path "$d/b/Cargo.toml" --target-dir "$d/out" -- -Csave-temps -Clinker=true
