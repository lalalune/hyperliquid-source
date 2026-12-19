#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
d=work/blocking-115/${1:?fresh build}
test ! -e "$d"
mkdir -p "$d/src"
cp "$p"/Cargo.{toml,lock} "$d/"
cp "$p/main.rs" "$d/src/"
cp research/work-items/RE-001-foundation-discard-2b2b3f0/worker.rs "$d/src/lib.rs"
cd "$d"
export RUSTFLAGS='-C save-temps'
for mode in retain partition implicit; do
    units=1
    if [[ $mode == partition ]]; then units=16; fi
    if [[ $mode == implicit ]]; then sed -i '/drop_in_place/d' src/main.rs; fi
    cargo +1.95.0 rustc --locked --offline --release -j5 --bin blocking_probe -- \
        -Ccodegen-units=$units -Cllvm-args=-inline-threshold=225
    key=$(find target/release/deps -samefile target/release/blocking_probe -name 'blocking_probe-*')
    mkdir "$mode"
    cp "$key".blocking_probe*.rcgu.o "$mode/"
done
