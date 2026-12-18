#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=$(mktemp -d work/row-clone.XXXXXXXX)
h=research/work-items/RE-007-node115-asset-decimals/harness
unset RUSTFLAGS
rustc +1.95.0 -Vv
python3 -c 'import elftools,capstone;print(elftools.__version__,capstone.__version__)'
sha256sum artifacts/node/115/hl-node "$h"/Cargo.{toml,lock}
(cd "$p"; rustfmt +1.95.0 --edition 2021 --check *.rs; sha256sum *.rs)
cargo +1.95.0 build --offline --locked --manifest-path "$h/Cargo.toml" --release -j4 \
    --target x86_64-unknown-linux-gnu --target-dir "$d" -p tikv-jemallocator
deps="$d/x86_64-unknown-linux-gnu/release/deps"
jem=("$deps"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
flags=(--edition=2021 -O -Coverflow-checks=yes -Ldependency="$deps"
    --extern tikv_jemallocator="${jem[0]}" "$p/rows.rs")
rustc +1.95.0 "${flags[@]}" --test -o "$d/test"
"$d/test" --test-threads=1
for k in a b control; do
    mkdir "$d/$k"
    n=1
    if [[ $k == control ]]; then n=4;fi
    rustc +1.95.0 "${flags[@]}" --out-dir "$d/$k" -Ccodegen-units="$n" \
        -Clto=thin -Csave-temps -Cllvm-args=-threads=2
done
python3 -B "$p/census.py" "$d" "$@"
