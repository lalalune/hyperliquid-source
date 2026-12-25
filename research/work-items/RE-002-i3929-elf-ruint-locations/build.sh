#!/usr/bin/env bash
set -eu
p=$(dirname "$0")
d=$1
mkdir -p "$d/src"
h=research/work-items/RE-002-i3929-ruint-serde-census/harness
cp "$h"/Cargo.{toml,lock} "$d/"
sed -i 's/=1.21.1/=1.20.0/' "$d/Cargo.toml"
patch --batch --fuzz=0 "$d/Cargo.lock" <"$p/lock.patch"
echo "433d8a9b159099e2ba0e61cebf1c5696c799d9cd818e22395106c024bf27d91c  $d/Cargo.lock" | sha256sum -c -
cp "$p/probe.rs" "$d/src/main.rs"
case $2 in
    full) ;;
    narrow) sed -i '/exercise::<512,8>/d' "$d/src/main.rs" ;;
    *) exit 2 ;;
esac
src=$(cargo +1.95.0 metadata --locked --offline --filter-platform x86_64-unknown-linux-gnu --manifest-path "$d/Cargo.toml" --format-version 1 | python3 -c 'import json,sys,pathlib; p, = [v for v in json.load(sys.stdin)["packages"] if v["name"]=="ruint" and v["version"]=="1.20.0"]; print(pathlib.Path(p["manifest_path"]).parent)')
export CFLAGS=-g0 RUSTFLAGS="--remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/ruint" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --manifest-path "$d/Cargo.toml" --locked --offline --release -j2 --target-dir "$d/out" -- -Clink-arg=-Wl,--emit-relocs
cp "$d/out/release/hl_ru_probe" "$d/$2"
sha256sum "$d/$2"
