#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
d=$1
h=research/work-items/RE-011-i3922-jsonrpsee-server-glue/harness
echo "dd2f824b66e3fa09c3504c49713c6dcd57c04f821e0d664198b6a3d5a5d8a94f  $h/Cargo.lock" | sha256sum -c -
CFLAGS=-g0 cargo +1.95.0 build --locked --offline -j4 --release --lib \
  --manifest-path "$h/Cargo.toml" --target-dir "$d"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csave-temps -Clto=thin -L "dependency=$d/release/deps")
deps=()
for name in alloy_consensus serde_json tikv_jemallocator; do
    files=("$d/release/deps/lib$name"-*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    deps+=(--extern "$name=${files[0]}")
done
mkdir -p "$d/lib" "$d/direct"
rustc +1.95.0 "${flags[@]}" "${deps[@]}" --crate-type=rlib -Clinker-plugin-lto \
  -Ccodegen-units=16 "$p/headers.rs" -o "$d/lib/libheaders.rlib"
rustc +1.95.0 "${flags[@]}" --extern headers="$d/lib/libheaders.rlib" \
  "$p/main.rs" -o "$d/lib/probe"
rustc +1.95.0 "${flags[@]}" "${deps[@]}" --cfg direct "$p/headers.rs" -o "$d/direct/probe"
