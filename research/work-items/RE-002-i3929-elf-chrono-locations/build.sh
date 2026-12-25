#!/usr/bin/env bash
set -eu
p=research/work-items/RE-002-i3929-chrono-delayedformat-census/harness
d=$1
mkdir -p "$d/src"
cp "$p"/Cargo.{toml,lock} "$d/"
printf '
[profile.release.package.hl_chrono_fmt_probe]
codegen-units = %s
' "$2" >>"$d/Cargo.toml"
sed -i 's/tikv-jemallocator = "=0.6.0"/tikv-jemallocator = { version = "=0.6.0", features = ["profiling", "stats"] }/' "$d/Cargo.toml"
cp "$p/src/lib.rs" "$d/src/"
cp "$(dirname "$0")/probe.rs" "$d/src/main.rs"
src=$(cargo +1.95.0 metadata --locked --offline --filter-platform x86_64-unknown-linux-gnu --manifest-path "$d/Cargo.toml" --format-version 1 | python3 -c 'import json,sys,pathlib; p, = [v for v in json.load(sys.stdin)["packages"] if v["name"]=="chrono" and v["version"]=="0.4.38"]; print(pathlib.Path(p["manifest_path"]).parent)')
export CFLAGS=-g0 RUSTFLAGS="--remap-path-prefix=$src=/home/ubuntu/hl/code_Mainnet/z_vendor/chrono" CARGO_INCREMENTAL=0
cargo +1.95.0 rustc --bin hl_chrono_fmt_probe --manifest-path "$d/Cargo.toml" --locked --offline --release -j2 --target-dir "$d/out" -- -Clink-arg=-Wl,--emit-relocs
cp "$d/out/release/hl_chrono_fmt_probe" "$d/base"
sha256sum "$d/base"
