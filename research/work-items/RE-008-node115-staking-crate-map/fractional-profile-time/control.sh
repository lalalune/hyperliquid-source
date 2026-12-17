#!/bin/bash
set -euo pipefail
mkdir -p work
tmp=$(mktemp -d "$PWD/work/change.XXXXXX")
ln -s "$PWD"/src/node115-* "$tmp/"
mkdir "$tmp/candidate"
cp -r src/node115-staking/{Cargo.toml,Cargo.lock,src,tests} "$tmp/candidate/"
cd "$tmp/candidate"
sed -i 's/saturating_add(u64::from(remainder))/saturating_add(0)/' src/validator_lifecycle.rs
if cargo test --offline --locked --test supplied_cooldown fractional_profile >control.log 2>&1; then exit 1; fi
grep -A3 'panicked at' control.log
grep -q 'right: Err(309)' control.log
