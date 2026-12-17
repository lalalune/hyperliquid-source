#!/bin/bash
set -euo pipefail
mkdir -p work
tmp=$(mktemp -d "$PWD/work/change.XXXXXX")
ln -s "$PWD"/src/node115-* "$tmp/"
mkdir "$tmp/candidate"
cp -r src/node115-staking/{Cargo.toml,Cargo.lock,src,tests} "$tmp/candidate/"
cd "$tmp/candidate"
sed -i 's/new_profile.name.len(), 100)/new_profile.name.len(), 101)/' src/validator_lifecycle.rs
if cargo test --offline --locked --test change_input_bounds >control.log 2>&1; then exit 1; fi
grep -A2 'assertion .* failed: 1 100 101 1000' control.log
