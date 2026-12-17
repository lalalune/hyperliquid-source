#!/bin/bash
set -euo pipefail
root=$PWD
packet=$(realpath "$(dirname "$0")")
out=$root/work/eip2930-probe
mkdir -p "$out/src"
cp "$packet/probe.rs" "$out/src/main.rs"
cat > "$out/Cargo.toml" <<'EOF'
[package]
name = "eip2930_probe"
version = "0.0.0"
edition = "2021"
[workspace]
[dependencies]
alloy-eip2930 = "=0.2.4"
alloy-rlp = "=0.3.17"
[profile.release]
overflow-checks = true
EOF
sed -n '/^\[patch.crates-io\]/,$p' "$packet/../RE-002-node115-deps-wave-alloy-serde/Cargo.toml" | sed "s|../../../src/|$root/src/|g" >> "$out/Cargo.toml"
cp "$packet/probe.lock" "$out/Cargo.lock"
cd "$out"
rustc +1.95.0 -V
cargo +1.95.0 rustc --offline --locked -j2 --release -- --emit=obj,link
target/release/eip2930_probe
