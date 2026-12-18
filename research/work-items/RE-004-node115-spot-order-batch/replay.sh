#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
src=research/work-items/RE-004-node115-spot-iterator-compiled/probe.rs
model=research/work-items/RE-004-node115-pair-indices/harness
mkdir -p work
out=$(mktemp -d work/order-batch.XXXXXXXX)
rustc +1.95.0 -Vv
sha256sum "$model"/{Cargo.toml,Cargo.lock,bin/Cargo.toml} "$src"
(cd "$p" && sha256sum batch.rs orders.rs)
unset RUSTFLAGS
cargo +1.95.0 build --offline --locked -j4 --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$model/Cargo.toml" --target-dir "$out/target"
d="$out/target/x86_64-unknown-linux-gnu/release/deps"
jem=("$d"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
flags=(--target x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Ccodegen-units=4
       -Coverflow-checks=on -Ldependency="$d" --extern tikv_jemallocator="${jem[0]}")
cp "$p/orders.rs" "$out/orders.rs"
cp "$p/batch.rs" "$out/batch.rs"
sed '1,2d; /^fn main()/,/^}/d' "$src" >"$out/source.rs"
for pass in a b; do
    mkdir "$out/$pass"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 \
        -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=480 \
        --out-dir "$out/$pass" "$out/batch.rs"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 \
        -Cllvm-args=-inline-threshold=225 -Cllvm-args=-inlinehint-threshold=480 \
        -Cllvm-args=-inlinecold-threshold=0 --out-dir "$out/$pass" "$out/orders.rs"
done
rustc +1.95.0 "${flags[@]}" --test "$out/orders.rs" -o "$out/checked"
"$out/checked" --test-threads=1
rustc +1.95.0 "${flags[@]}" --test "$out/batch.rs" -o "$out/test"
"$out/test" --test-threads=1
python3 "$p/census.py" "$out" "$@"
