#!/bin/bash
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
test ! -e "$out/ctx"
items=research/work-items
alloy=RE-002-node115-deps-wave-alloy-serde
jem=RE-002-i3929-sysroot-btree-fromiter-census/harness
src="$out/ctx/$items"
mkdir -p "$src/$jem" "$out/empty" "$out/objects"
ln -s "$PWD/src" "$out/ctx/src"
cp "$items/$jem/jem_abi.rs" "$src/$jem/"
cp -a "$items/$alloy" "$src/"
cd "$src/$alloy"
sed -i -e 's|node115-db/vendor/serde_json-1.0.157|global-constants/vendor/serde_json-1.0.152|' \
    -e 's/=1.0.157/=1.0.152/' \
    -e 's|net-utils/vendor/bytes-1.12.2|node115-l1-block-number-precompile/vendor/bytes-1.11.1|' Cargo.toml
sed -i -e '/^name = "serde_json"/{n;s/1.0.157/1.0.152/;}' -e '/^name = "bytes"/{n;s/1.12.2/1.11.1/;}' Cargo.lock
echo "1b70f2ad702a5e77d8ab10cf06be698d81bfdadaf12a0a37fc01154495ce432b  Cargo.lock" | sha256sum -c -
RUSTFLAGS="-C symbol-mangling-version=v0 --remap-path-prefix=$out/ctx=/src" \
    CARGO_HOME="$out/empty" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
    cargo +1.95.0 build -j2 --locked --release --offline --features json-str --lib --target-dir "$out/target"
cd "$out"
deps=$out/target/release/deps
flags=(--edition=2021 -O -Coverflow-checks=yes -Clto=thin -Csave-temps -Clinker=true
       -Csymbol-mangling-version=v0 -Ccodegen-units=16 -L "dependency=$deps")
for name in alloy_primitives serde_json jem_abi serde; do
    candidates=()
    for file in "$deps"/lib"$name"-*.rlib; do
        if [[ $name == serde ]]; then
            base=$(basename "$file" .rlib)
            python3 -c 'import json,sys; sys.exit("derive" not in json.loads(json.load(open(sys.argv[1]))["features"]))' \
                "$out/target/release/.fingerprint/${base#lib}/lib-serde.json" || continue
        fi
        candidates+=("$file")
    done
    test "${#candidates[@]}" = 1
    flags+=(--extern "$name=${candidates[0]}")
done
cp "$p/visitor.rs" .
rustc +1.95.0 "${flags[@]}" visitor.rs
cp visitor.visitor*.rcgu.o objects/
mkdir without
sed '/#\[serde(skip)\]/,+1d' visitor.rs >without/visitor.rs
cd without
rustc +1.95.0 "${flags[@]}" visitor.rs
