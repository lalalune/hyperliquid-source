#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-009-node115-restore-metadata
python3 -B "$p/verify_restore_metadata.py"
export CARGO_TARGET_DIR=${1:-$(mktemp -d "$PWD/work/restore-metadata.XXXXXXXX")}
export RUSTDOC="$(rustup which --toolchain 1.95.0 rustdoc)"
rustfmt +1.95.0 --config skip_children=true --edition 2024 --check src/node115-db/src/db_home/restore.rs src/node115-base/src/metadata_probe.rs
for crate in node115-owned-db-open/restore-copy node115-checkpoint-discovery;do
  cargo +1.95.0 fmt --manifest-path "src/$crate/Cargo.toml" --check
  cargo +1.95.0 clippy --offline --locked --all-targets --manifest-path "src/$crate/Cargo.toml" -- -D warnings
done
rustc +1.95.0 -Vv
for c in node115-checkpoint-discovery node115-db node115-abci-checkpoint-replay-fixture node115-owned-db-open/restore-copy;do
 for flag in '' --release;do
  echo "cargo +1.95.0 test --offline --locked $flag --manifest-path src/$c/Cargo.toml"
  cargo +1.95.0 test --offline --locked $flag --manifest-path "src/$c/Cargo.toml"
 done
done
