#!/bin/bash
set -euo pipefail
mkdir -p work
tmp=$(mktemp -d "$PWD/work/change.XXXXXX")
ln -s "$PWD"/src/node115-* "$tmp/"
mkdir "$tmp/candidate"
cp -r src/node115-staking/{Cargo.toml,Cargo.lock,src,tests} "$tmp/candidate/"
cd "$tmp/candidate"
sed -i 's/i64::MAX as u64/i64::MAX as u64 - 1/' src/validator_lifecycle.rs
if cargo test --offline --locked --test supplied_cooldown duration_cap >control.log 2>&1; then exit 1; fi
grep -A4 'panicked at' control.log
