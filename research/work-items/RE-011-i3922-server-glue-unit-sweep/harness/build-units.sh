set -eu
N=$1; T=$2
cd "$(dirname "$0")"
cp Cargo.toml Cargo.toml.base
sed -i "/^\[profile.release.package.evm_rpc_probe\]/{n;s/^codegen-units = .*/codegen-units = $N/}" Cargo.toml
grep -A1 'package.evm_rpc_probe' Cargo.toml
find "$T/release/deps" -name '*evm_rpc_probe*' -delete 2>/dev/null || true
find "$T/release/deps" -name 'app-*' -delete 2>/dev/null || true
CARGO_TARGET_DIR="$T" RUSTFLAGS='-C save-temps' CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline 2>&1 | tail -1
mv Cargo.toml.base Cargo.toml
