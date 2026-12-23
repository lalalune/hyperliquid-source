#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
model=research/work-items/RE-004-node115-pair-indices/harness
mkdir -p work
out=$(mktemp -d work/pair-books.XXXXXXXX)
rustc +1.95.0 -Vv
sha256sum "$model"/{Cargo.toml,Cargo.lock,bin/Cargo.toml} "$p/books.rs"
unset RUSTFLAGS
cargo +1.95.0 build --offline --locked -j4 --release --target x86_64-unknown-linux-gnu \
    --manifest-path "$model/Cargo.toml" --target-dir "$out/target"
d="$out/target/x86_64-unknown-linux-gnu/release/deps"
jem=("$d"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
flags=(--remap-path-prefix "$p/=" --target x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Ccodegen-units=8
       -Coverflow-checks=on -Ldependency="$d" --extern tikv_jemallocator="${jem[0]}")
for pass in a b wrong; do
    src="$p/books.rs"
    if [[ $pass == wrong ]]; then
        sed 's/spot_meta::pair(pairs, it.pair)\[1\]/spot_meta::pair(pairs, it.pair)[2]/' "$src" >"$out/books.rs"
        src="$out/books.rs"
        cp -r "$p/l1" "$out/l1"
    fi
    mkdir "$out/$pass"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps -Cllvm-args=-threads=4 \
        --out-dir "$out/$pass" "$src"
done
python3 "$p/census.py" "$out" "$@"
rustc +1.95.0 "${flags[@]}" --test "$p/books.rs" -o "$out/test"
"$out/test" --test-threads=1
echo 'Spot pair book checks passed'
