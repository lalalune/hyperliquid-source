set -eu
m=upstream/order_book_server/Cargo.toml
d=$1
deps=$d/release/deps
jem=$2/release/deps
CARGO_TARGET_DIR="$PWD/$d" CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true RUSTFLAGS="-C save-temps" cargo +1.95.0 build --manifest-path "$m" -p http --offline --release --locked -j3
rustc +1.95.0 --edition=2024 -O -Csave-temps -Clto=thin -Ccodegen-units=16 -Coverflow-checks=yes --extern tikv_jemallocator=$(echo "$jem"/libtikv_jemallocator-*.rlib) -Ldependency="$jem" --extern http=$(echo "$deps"/libhttp-*.rlib) -Ldependency="$deps" "$(dirname "$0")/ext.rs" -o "$d/ext"
