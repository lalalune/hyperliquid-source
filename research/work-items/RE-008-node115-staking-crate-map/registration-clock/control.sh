#!/bin/bash
set -euo pipefail
mkdir -p work
tmp=$(mktemp -d "$PWD/work/change.XXXXXX")
ln -s "$PWD"/src/node115-* "$tmp/"
mkdir "$tmp/candidate"
cp -r src/node115-staking/{Cargo.toml,Cargo.lock,src,tests} "$tmp/candidate/"
cd "$tmp/candidate"
sed -i 's/JailingTime::new(719_163, 0, 0)/JailingTime::new(719_164, 0, 0)/' src/validator_lifecycle.rs
if cargo test --offline --locked --test supplied_cooldown registration_does >control.log 2>&1; then exit 1; fi
grep -A1 'panicked at' control.log
