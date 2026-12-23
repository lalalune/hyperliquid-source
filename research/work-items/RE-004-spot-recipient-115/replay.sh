#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
out=$(mktemp -d work/spot-recipient.XXXXXXXX)
rustc +1.95.0 -vV
python3 -c 'import sys, capstone, elftools; print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum "$p/spot.rs" "$p/controls.rs" src/node115-base/src/l1_map.rs
flags=(--remap-path-prefix "$p/=" --edition 2024 --crate-name spot -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16)
for pass in first second; do
    mkdir "$out/$pass"
    rustc +1.95.0 "${flags[@]}" --crate-type lib --emit=obj --out-dir "$out/$pass" "$p/spot.rs"
done
j=research/work-items/RE-004-i3908-assets-json-struct-readers-wave2c
json=work/spot-recipient-json-deps
sha256sum "$p/rate.rs" "$j/Cargo.lock" "$j/Cargo.toml"
cargo +1.95.0 build --quiet --manifest-path "$j/Cargo.toml" --offline --locked --release -j3 --target-dir "$json" -p serde_json -p serde
deps="$json/release/deps"
serde=("$deps"/libserde-*.rlib)
sj=("$deps"/libserde_json-*.rlib)
test "${#serde[@]}:${#sj[@]}" = 1:1
num=(-L "dependency=$deps" --extern "serde=${serde[0]}" --extern "serde_json=${sj[0]}")
for pass in first second; do
    mkdir "$out/$pass/json"
    rustc +1.95.0 --edition 2024 -Copt-level=3 -Coverflow-checks=yes "${num[@]}" -Ccodegen-units=16 -Clto=thin -Cllvm-args=-threads=1 --emit=obj --out-dir "$out/$pass/json" "$p/rate.rs"
done
lib=work/spot-recipient-deps
sha256sum src/node115-assets/{Cargo.lock,src/meta.rs}
cargo +1.95.0 build --quiet --locked --offline --release -j 3 --manifest-path src/node115-assets/Cargo.toml --target-dir "$lib"
rustc +1.95.0 "${flags[@]}" -L "dependency=$lib/release/deps" --extern "node115_assets=$lib/release/libnode115_assets.rlib" "${num[@]}" --test "$p/spot.rs" -o "$out/tests"
"$out/tests" --test-threads=1
python3 -B "$p/verify.py" "$out" "$@"
