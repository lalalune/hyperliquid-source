#!/bin/bash
set -euo pipefail
out=${1:?give a fresh output path}
p=research/work-items
mkdir "$out"
cp -r "$p/RE-011-node115-evm-block-node-176cc20/harness" "$out/model"
cp "$p/RE-011-evm-tx-collect-1768fe0/transactions.rs" "$out/model/rethp/src/lib.rs"
roots="$p/RE-011-evm-archive-row-drop-230e6e0/roots.rs"
cp "$roots" "$out/model/src/main.rs"
cargo +1.95.0 build --offline --release --locked -j2 --manifest-path "$out/model/Cargo.toml" --target-dir "$out/target"
deps="$out/target/release/deps"
args=()
for r in hlevm rethp tikv_jemallocator; do
    files=("$deps"/lib"$r"-*.rlib)
    test "${#files[@]}" = 1
    args+=(--extern "$r=${files[0]}")
done
sed 's/^fn main()/fn keep()/' "$roots" >"$out/projection.rs"
cat "$(dirname "$0")/project.rs" >>"$out/projection.rs"
for kind in exported direct; do
    mkdir "$out/$kind"
    opt=()
    if [ "$kind" = direct ]; then opt=(--cfg direct); fi
    rustc +1.95.0 --edition 2021 --crate-type rlib -Copt-level=3 \
        -Csymbol-mangling-version=v0 -Ccodegen-units=1 -Coverflow-checks=yes \
        --emit=obj --crate-name scan -L dependency="$deps" "${args[@]}" "${opt[@]}" \
        "$out/projection.rs" -o "$out/$kind/test.scan.rcgu.o"
done
