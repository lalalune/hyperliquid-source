set -eu
p=$(dirname "$0")
mkdir -p work
tmp=$(mktemp -d work/check3910.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
rustc -V
cargo build --offline --locked --manifest-path src/node115-db/Cargo.toml
d=src/node115-db/target/debug
rustc --edition=2024 "$p/probe.rs" -L dependency="$d/deps" --extern node115_db="$d/libnode115_db.rlib" -C link-arg=-Wl,--wrap=statx -o "$tmp/check"
"$tmp/check" "$tmp"
