set -eu
N=$1; T=$2
cd "$(dirname "$0")"
cp Cargo.toml Cargo.toml.base
printf '[profile.release.package.hl_hf_probe]\ncodegen-units = %s\n' "$N" >> Cargo.toml
find "$T/release/deps" -name 'hl_hf_probe-*' -delete 2>/dev/null || true
CARGO_TARGET_DIR="$T" RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline 2>&1 | tail -1
mv Cargo.toml.base Cargo.toml
