#!/usr/bin/env bash
# Compile with an extra unit variant in place of the alias. Never run the binary.
set -eu
p=$(dirname "$0")
sandbox=$(mktemp -d work/fee-variant.XXXXXX)
mkdir "$sandbox/src"
cp "$p"/{Cargo.lock,build.sh} "$sandbox/"
sed -e 's@../../../src/@../../src/@g' -e 's@../RE-008-@../../research/work-items/RE-008-@g' "$p/Cargo.toml" >"$sandbox/Cargo.toml"
cp "$p/src/main.rs" "$sandbox/src/"
sed -e '/#\[serde(alias = "setFeeScale")\]/d' -e '/^    SetDeployerFees,$/a\    SetFeeScale,' "$p/src/lib.rs" >"$sandbox/src/lib.rs"
bash "$sandbox/build.sh" "$1"
