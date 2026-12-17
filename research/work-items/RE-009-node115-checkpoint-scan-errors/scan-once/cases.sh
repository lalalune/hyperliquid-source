set -eu
w=$(mktemp -d)
trap 'rm -rf "$w"' EXIT
cargo +1.95.0 build --offline --locked --quiet --manifest-path src/node115-db/Cargo.toml --target-dir "$w"
rustc +1.95.0 --edition=2024 "$(dirname "$0")/cases.rs" -L dependency="$w/debug/deps" --extern node115_db="$w/debug/libnode115_db.rlib" -o "$w/cases"
for arg in normal /cham/; do
  echo "argument=$arg"
  for case in empty rejected success; do
    (cd "$(mktemp -d "$w/home.XXXXXX")" && "$w/cases" "$case" "$arg")
done
done
