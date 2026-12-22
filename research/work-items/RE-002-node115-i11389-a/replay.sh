#!/bin/bash
set -euo pipefail
p=research/work-items/RE-002-node115-i11389-a
v=$PWD/src/node-runtime/vendor
d=$(mktemp -d work/i11389-a.XXXXXXXX)
mkdir "$d/src"
cp "$p"/Cargo.{toml,lock} "$d/"
cp "$p/lib.rs" "$d/src/"
cp -R "$v/rmp-0.8.15" "$v/rmp-serde-1.3.0" "$d/"
enc="$d/rmp-serde-1.3.0/src/encode.rs"
sed -i 's/^struct FallibleWriter/pub struct FallibleWriter/' "$enc"
cat "$p/fee.rs" >> "$enc"
(
    cd "$d"
    export RUSTFLAGS='-C save-temps -Awarnings'
    opts=(--locked --offline -q -j2 --config 'source.crates-io.replace-with="local"' --config "source.local.directory=\"$v\"")
    cargo +1.95.0 build --release "${opts[@]}"
    cargo +1.95.0 test --lib "${opts[@]}"
)
python3 "$p/compare.py" "$d/target/release/deps" "$d"
for f in raw.bin placed.bin candidate.json offline.log; do
    cmp "$d/$f" "$p/$f"
done
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
