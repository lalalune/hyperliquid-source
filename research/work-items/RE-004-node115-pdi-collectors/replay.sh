#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-007-node115-asset-decimals/harness
marks=research/work-items/RE-004-node115-asset-price-triple/marks.rs
base=src/node115-assets
mkdir -p work
out=$(mktemp -d work/pdi-prices.XXXXXXXX)
unset RUSTFLAGS
rustc +1.95.0 -Vv
python3 -c 'import platform,capstone,elftools; print(platform.python_version(),capstone.__version__,elftools.__version__)'
sha256sum artifacts/node/115/hl-node "$base"/{src,tests}/pdi_collect.rs "$marks" \
    "$h"/{Cargo.toml,Cargo.lock,src/*.rs,books/Cargo.toml,books/src/lib.rs} tools/x86_115.py
(cd "$p" && rustfmt +1.95.0 --edition 2021 --check *.rs && sha256sum *.rs)
cp -R "$h" "$out/prices"
s="$out/prices/src"
sed -i 's|../../RE-007-node115-oracle-decimal|../../../research/work-items/RE-007-node115-oracle-decimal|' "$out/prices/Cargo.toml"
cp "$base/src/pdi_collect.rs" "$s/pdi.rs"
cat "$marks" "$p/collect.rs" >"$s/marks.rs"
cp "$p/allocator.rs" "$s/"
sed -i '/^mod first;/a mod pdi;\nmod marks;
 /^#\[global_allocator\]/,+1c include!("allocator.rs");
 /^fn main() {/a\    black_box(pdi::PdiCollectMeta::collect as *const ());\n    black_box(marks::collect as *const ());
' "$s/main.rs"
echo '#[cfg(test)] mod pdi_tests;' >>"$s/main.rs"
sed 's/use node115_assets::pdi_collect/use crate::pdi/;s/, \[\]);/, [0u64; 0]);/' "$base/tests/pdi_collect.rs" >"$s/pdi_tests.rs"
(cd "$s" && sha256sum *.rs)
args=(--offline --locked -j4 --manifest-path "$out/prices/Cargo.toml")
for pass in a b; do
    RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release "${args[@]}" --target-dir "$out/$pass"
done
RUSTFLAGS="-C save-temps" cargo +1.95.0 rustc --release "${args[@]}" --target-dir "$out/plain" -- --cfg plain
cargo +1.95.0 test "${args[@]}" --target-dir "$out/test" -- --test-threads=1
for pass in a b plain; do
    d="$out/${pass/plain/a}/release/deps"
    jem=("$d"/libtikv_jemallocator-*.rlib)
    test "${#jem[@]}" = 1
    flags=(--edition=2021 -Copt-level=3 -Ccodegen-units=4 -Coverflow-checks=on
           -Ldependency="$d" --extern tikv_jemallocator="${jem[0]}")
    if [[ $pass == a ]]; then
        rustc +1.95.0 "${flags[@]}" --test "$p/books.rs" -o "$out/tests"
        "$out/tests" --test-threads=1
    fi
    mkdir -p "$out/$pass"
    if [[ $pass == plain ]]; then flags+=(--cfg plain); fi
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps -Cllvm-args=-threads=2 \
        --out-dir "$out/$pass" "$p/books.rs"
done
python3 -B "$p/stored.py" "$out" "$@"
python3 -B "$p/census.py" "$out" "$@"
