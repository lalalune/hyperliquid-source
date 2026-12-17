set -euo pipefail
q=$(dirname "$0")
w=$1
mkdir -p "$w"
base=$q/..
cp "$base"/diagnostic-construct/Cargo.lock "$base"/paths.rs "$w"
sed 's|../../../src|../../src|;s|../RE-009|../../research/work-items/RE-009|' "$base/Cargo.toml" > "$w/Cargo.toml"
sed 's|../../../src|../../src|' "$base/scan.rs" > "$w/scan.rs"
rustc +1.95.0 -Vv
sha256sum artifacts/node/115/hl-node src/node115-db/src/db_home{.rs,/exact.rs} src/node115-checkpoint-discovery/src/lib.rs
cargo +1.95.0 build --quiet --offline --locked --release --lib --manifest-path "$w/Cargo.toml" --target-dir "$w/deps"
for dir in "$w"/{first,second}; do
    mkdir -p "$dir"
    bash "$q/build.sh" "$w" "$dir"
    bin=$PWD/$dir/main
    (cd "$(mktemp -d "$dir/home.XXXXXXXX")" && "$bin")
done
python3 -B "$q/check.py" "$@"
