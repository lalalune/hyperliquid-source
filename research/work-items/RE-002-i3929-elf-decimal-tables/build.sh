set -eu
mkdir -p "$1"
rustc +1.95.0 --crate-name units --crate-type lib --edition 2021 -O \
    -C overflow-checks=yes --emit=obj "$(dirname "$0")/units.rs" -o "$1/units.o"
cargo +1.95.0 rustc --manifest-path src/node115-assets/Cargo.toml --release \
    --offline --locked -j4 --lib --target-dir "$1" -- \
    -C overflow-checks=yes -C codegen-units=1 --emit=obj
