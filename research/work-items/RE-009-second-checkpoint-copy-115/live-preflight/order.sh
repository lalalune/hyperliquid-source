set -eu
q=$(dirname "$0")
tmp=$(mktemp -d work/live-order.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
cargo build --offline --locked --manifest-path src/node115-db/Cargo.toml
d=src/node115-db/target/debug
rustc --edition=2024 "$q/order.rs" -L dependency="$d/deps" --extern node115_db="$d/libnode115_db.rlib" -C link-arg=-Wl,--wrap=statx -o "$tmp/order"
(cd "$tmp" && ./order)
