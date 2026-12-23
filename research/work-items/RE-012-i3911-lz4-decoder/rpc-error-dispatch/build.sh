#!/bin/bash
set -eu
q=$(realpath "$(dirname "$0")")
cd work/lzproof
sha256sum -c <<'HASH'
373f5eceeeab7925e0c1098212f2fbc4d416adec9d35051a6ab251e824c1854a  0.11.6.crate
b3d1d046238990b9cf5bcde22a3fb3584ee5cf65fb2765f454ed428c7a0063da  anyhow.crate
HASH
tar xf 0.11.6.crate
tar xf anyhow.crate
for d in errprobe second; do
    mkdir "$d"
    mkdir "$d/src"
    cp "$q/prefix.rs" "$d/src/main.rs"
    for f in Cargo.toml Cargo.lock; do cp "$q/$f.in" "$d/$f"; done
    (cd "$d" && RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --release --locked --offline -j4 -- -Clink-arg=-Wl,--emit-relocs)
done
