#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-checkpoint-probes
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/checkpoint-probes.XXXXXXXX")}
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
python3 -B "$p/verify_probes.py"
cargo +1.95.0 fmt --manifest-path src/node115-checkpoint-discovery/Cargo.toml --check
cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path src/node115-checkpoint-discovery/Cargo.toml -- -D warnings
rustc +1.95.0 -Vv
for c in node115-checkpoint-discovery node115-db node115-abci-checkpoint-replay-fixture node115-owned-db-open/restore-copy;do
 for flag in '' --release;do
  echo "cargo +1.95.0 test --offline --locked $flag --manifest-path src/$c/Cargo.toml"
  cargo +1.95.0 test --offline --locked $flag --manifest-path "src/$c/Cargo.toml"
 done
done
