set -euo pipefail
out=$1
mkdir "$out"
# Use the locked compiler and allocator graph of the map probe.
manifest=research/work-items/RE-001-node115-alt-vote-maps/Cargo.toml
target=x86_64-unknown-linux-gnu
export RUSTFLAGS=-Csymbol-mangling-version=v0 CARGO_INCREMENTAL=0
cargo +1.95.0 build --manifest-path "$manifest" -p tikv-jemallocator --locked --offline -j4 --release --target "$target" --target-dir "$out"
deps="$out/$target/release/deps"
alloc=("$deps"/libtikv_jemallocator-*.rlib)
rustc +1.95.0 --edition=2024 --target "$target" -Csymbol-mangling-version=v0 \
    -Coverflow-checks=yes -Copt-level=3 -Ldependency="$deps" --extern tikv_jemallocator="$alloc" \
    -Clto=thin -Csave-temps -Clinker=true -Ccodegen-units=16 --out-dir "$out" "$(dirname "$0")/it81.rs"
