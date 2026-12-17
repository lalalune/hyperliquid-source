set -eu
base=$(dirname "$0")/..
w=$1
mkdir -p "$w"
cp "$base"/diagnostic-construct/Cargo.lock "$base"/paths.rs "$w"
sed 's|../../../src|../../src|;s|../RE-009|../../research/work-items/RE-009|' "$base/Cargo.toml" > "$w/Cargo.toml"
sed 's|../../../src|../../src|' "$base/scan.rs" > "$w/scan.rs"
RUSTFLAGS='-C save-temps' cargo +1.95.0 build --quiet --locked --offline --release --lib --manifest-path "$w/Cargo.toml" --target-dir "$w/deps"
