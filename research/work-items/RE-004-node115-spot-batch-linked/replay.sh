#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
src=research/work-items/RE-004-node115-spot-iterator-compiled/probe.rs
model=research/work-items/RE-004-node115-pair-indices/harness
index=research/work-items/RE-006-i3915-orderbook-orig-size
mkdir -p work
out=$(mktemp -d work/linked-orders.XXXXXXXX)
rustc +1.95.0 -Vv
sha256sum "$model"/{Cargo.toml,Cargo.lock,bin/Cargo.toml} "$src" "$index"/{Cargo.toml,Cargo.lock,lib.rs}
(cd "$p" && sha256sum linked.rs index.patch)
unset RUSTFLAGS
cargo +1.95.0 build --offline --locked -j4 --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$model/Cargo.toml" --target-dir "$out/target"
CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --offline --locked -j4 --release \
    --manifest-path "$index/Cargo.toml" --target-dir "$out/index"
d="$out/target/x86_64-unknown-linux-gnu/release/deps"
j="$out/index/release/deps"
jem=("$d"/libtikv_jemallocator-*.rlib)
ix=("$j"/libindexmap-*.rlib)
test "${#jem[@]}" = 1
test "${#ix[@]}" = 1
flags=(--remap-path-prefix="$out"=spot-batch --edition=2021 -Copt-level=3 -Ccodegen-units=2 -Coverflow-checks=on
       -Ldependency="$d" --extern tikv_jemallocator="${jem[0]}"
       -Ldependency="$j" --extern indexmap="${ix[0]}")
sed '1,2d; /^fn main()/,/^}/d' "$src" >"$out/base.rs"
patch --batch -s -F0 -o "$out/source.rs" "$out/base.rs" <"$p/index.patch"
rustfmt +1.95.0 --edition 2021 --check "$out/source.rs" "$p/linked.rs"
cp "$p/linked.rs" "$out/linked.rs"
rustc +1.95.0 "${flags[@]}" --test "$out/linked.rs" -o "$out/tests"
"$out/tests" --test-threads=1
for pass in a b nested; do
    mkdir "$out/$pass"
    if [[ $pass == nested ]]; then
        sed -i '/let \&slot = book.orders.entries.get/d;s/book.slab.get(slot)/book.slab.get(*book.orders.entries.get(\&id)?)/' "$out/source.rs"
    fi
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps -Cllvm-args=-threads=2 \
        -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=480 \
        -Cllvm-args=-inlinecold-threshold=0 --out-dir "$out/$pass" "$out/linked.rs"
done
python3 -B "$p/verify.py" "$out" "$@"
