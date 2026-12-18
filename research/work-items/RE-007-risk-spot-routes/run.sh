#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
for i in a b; do
    dir=work/route-$i
    mkdir -p "$dir"
    deps=work/ob-deps-$i/release/deps
    jem=("$deps"/libtikv_jemallocator-*.rlib)
    test "${#jem[@]}" = 1
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --crate-type=lib --emit=obj -Ccodegen-units=16 \
      -Ldependency="$deps" --extern tikv_jemallocator="${jem[0]}" "$p/route.rs" --out-dir "$dir"
    rustc +1.95.0 --edition=2021 -O -Coverflow-checks=yes --test "$p/route.rs" -o "$dir/tests"
    "$dir/tests" --test-threads=1
done
python3 -B "$p/check_routes.py" "$@"
