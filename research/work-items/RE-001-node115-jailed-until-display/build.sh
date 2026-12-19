set -eu
p=$(dirname "$0")
dep=research/work-items/RE-007-node115-dex-registry-time-gate/probe
mkdir "$1"
cargo +1.95.0 build --manifest-path "$dep/Cargo.toml" --target-dir "$1/cache" --offline --locked --release -j5 -p chrono
lib="$1/cache/release/deps"
rustc +1.95.0 --edition=2024 -Csave-temps -Clto=thin -Clinker=true -Ccodegen-units=16 -O -Coverflow-checks=yes -Csymbol-mangling-version=v0 -L dependency="$lib" --extern chrono=$(echo "$lib"/libchrono-*.rlib) "$p/stamp.rs" --out-dir "$1"
