#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
d=work/http-header-115/${1:?fresh build}
test ! -e "$d"
mkdir -p "$d"
cp -R "$p"/{Cargo.toml,Cargo.lock,bytes.lock,src} "$d"
cd "$d"
export RUSTFLAGS='-C save-temps'
for mode in base import high units; do
    flags=(-Cllvm-args=-inline-threshold=250)
    units=4
    if [[ $mode == high ]]; then flags=(-Cllvm-args=-inline-threshold=325); fi
    if [[ $mode == units ]]; then units=16; fi
    if [[ $mode != base ]]; then flags+=(-Cllvm-args=-import-instr-limit=300); fi
    cargo +1.95.0 rustc --locked --offline --release --bin header_probe -j5 \
        --config "profile.release.package.header_probe.codegen-units=$units" -- "${flags[@]}"
    key=$(find target/release/deps -samefile target/release/header_probe -name 'header_probe-*')
    mkdir "$mode"
    cp "$key".{header_probe*,http-*,bytes-*}.rcgu.o "$mode/"
done
sed -i 's/1.11.1/1.12.2/' Cargo.toml
cp bytes.lock Cargo.lock
cargo +1.95.0 rustc --locked --offline --release --bin header_probe -j5 \
    --config 'profile.release.package.header_probe.codegen-units=4' -- \
    -Cllvm-args=-inline-threshold=250 -Cllvm-args=-import-instr-limit=300
key=$(find target/release/deps -samefile target/release/header_probe -name 'header_probe-*')
mkdir newer
cp "$key".{header_probe*,http-*,bytes-*}.rcgu.o newer/
