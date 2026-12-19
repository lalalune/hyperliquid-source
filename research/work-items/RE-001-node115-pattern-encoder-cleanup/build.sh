set -eu
p=$(dirname "$0")
dep=research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1
mkdir "$1"
cargo +1.95.0 build -j5 --offline --locked --release --manifest-path "$dep/Cargo.toml" --target-dir "$1/cache" -p log4rs -p tikv-jemallocator
lib="$1/cache/release/deps"
rustc +1.95.0 --edition=2024 -Csave-temps -Clto=thin -Clinker=true -Ccodegen-units=16 -O -Coverflow-checks=yes -L dependency="$lib" --extern log4rs=$(echo "$lib"/liblog4rs-*.rlib) --extern tikv_jemallocator=$(echo "$lib"/libtikv_jemallocator-*.rlib) "$p/pattern.rs" --out-dir "$1"
cat research/work-items/RE-001-i3906-stream-entry-guard/probe.rs "$p/extra.rs" >"$1/probe.rs"
rustc +1.95.0 --target x86_64-unknown-linux-gnu --edition=2021 --crate-type=staticlib \
  --emit=obj -Copt-level=3 -Coverflow-checks=true -Ccodegen-units=1 "$1/probe.rs" --out-dir "$1"
