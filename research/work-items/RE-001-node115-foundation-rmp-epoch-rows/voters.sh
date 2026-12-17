#!/usr/bin/env bash
# Probe both nested newtype names observed in the UserUsd path.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=$1
mkdir -p "$out/src"
cp "$here"/{Cargo.lock,build.sh} "$out/"
sed "s|path = \"\.\./|path = \"$here/../|g" "$here/Cargo.toml" >"$out/Cargo.toml"
sed -e 's/, Validator, ValidatorState, ValueState, H160/, ValidatorState, ValueState, Hash32/' \
    -e '/^pub type Votes/i#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]\npub struct BridgeValidator(pub Hash32);' \
    -e 's/ValueState<Validator, H160/ValueState<BridgeValidator, CValidator/' \
    "$here/src/lib.rs" >"$out/src/lib.rs"
sed -e 's/UserUsd, Validator, ValidatorState, H160/UserUsd, ValidatorState/' \
    -e 's/retain::<Validator/retain::<row_reads::BridgeValidator/' \
    -e 's/retain::<H160/retain::<CValidator/' "$here/src/main.rs" >"$out/src/main.rs"
bash "$out/build.sh" "$out/target"
