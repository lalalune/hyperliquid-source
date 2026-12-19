set -e
p=research/work-items/RE-001-node115-nybbles-ref-debug
h=research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness
d=$1
mkdir "$d"
cargo +1.95.0 build --locked --offline -p ruint -j4 --release --manifest-path "$p/Cargo.toml" --target-dir "$d"
cargo +1.95.0 build --locked --offline -p tikv-jemallocator -j4 --release --manifest-path "$h/Cargo.toml" --target-dir "$d/jem"
b=$d/release
j=$d/jem/release
rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes -Ccodegen-units=16 -Clinker=true -Csave-temps -Clto=thin -L dependency="$b/deps" -L dependency="$j/deps" --extern ruint="$b/libruint.rlib" --extern tikv_jemallocator="$j/libtikv_jemallocator.rlib" "$(dirname "$0")/debug.rs" --out-dir "$d"
