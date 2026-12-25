#!/bin/bash
set -eu
d=research/work-items/RE-016-node115-raw-response-translation/exponent-peer-differential
w=$(mktemp -d work/rpc-exp-XXXXXX)
mkdir "$w/src"
cp "$d/probe.rs" "$w/src/main.rs"
cp research/work-items/RE-002-node115-rmp-serde-json-monomorph-census/harness/Cargo.lock "$w/"
cat > "$w/Cargo.toml" <<'TOML'
[workspace]
[package]
name = "peer-number-comparison"
version = "0.0.0"
edition = "2024"
[dependencies]
serde_json = { version = "=1.0.154", features = ["raw_value"] }
evm-rpc = { path = "../../src/evm-rpc" }
node115-raw-response-translation = { path = "../../src/node115-raw-response-translation" }
node115-json-error-position = { path = "../../src/node115-json-error-position" }
[profile.release]
overflow-checks = true
TOML
rustc -V
cargo -V
sha256sum artifacts/node/115/hl-node "$d/probe.rs"
python3 -B "$d/trace.py"
cd "$w"
cargo build --offline -q
sha256sum Cargo.lock
echo a323ff47e9cfd8590a7ed263a320d039e56f520ca7fbce5f1ca1bd9b429814a5  Cargo.lock | sha256sum -c -
echo debug
cargo run --locked --offline -q
echo release
cargo run --release --locked --offline -q
