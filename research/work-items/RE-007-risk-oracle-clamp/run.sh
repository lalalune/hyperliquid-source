#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
out=$(mktemp -d work/mark.XXXXXXXX)
rustc +1.95.0 -Vv
cargo +1.95.0 -V
cargo +1.95.0 build --locked --offline --release -j4 --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml --target-dir work/risk-oracle-batch/target >"$out/deps.log" 2>&1
deps=work/risk-oracle-batch/target/release/deps
jem=("$deps"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
for build in a b; do
    mkdir "$out/$build"
    cp "$p/batch.rs" "$out/$build/batch.rs"
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256 -Csave-temps -Clinker=true -Clto=thin \
        --remap-path-prefix="$out/$build"=. -Ldependency="$deps" --extern "tikv_jemallocator=${jem[0]}" --out-dir "$out/$build" "$out/$build/batch.rs"
done
rustc +1.95.0 --edition=2021 --test "$p/batch.rs" -o "$out/test"
"$out/test" --test-threads=1 | sed 's/; finished in .*//'
python3 -B "$p/verify.py" "$out" "$@"
