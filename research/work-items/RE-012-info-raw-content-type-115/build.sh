#!/usr/bin/env bash
set -euo pipefail
p=research/work-items/RE-012-info-raw-content-type-115
d=${1:?fresh work directory}
[[ "$d" = work/* && ! -e "$d" ]]
RUSTFLAGS="-A dangerous_implicit_autorefs" cargo +1.95.0 build -j5 --offline --locked --release --manifest-path research/work-items/RE-015-node115-info-api-identity-batch-10/harness/Cargo.toml --target-dir "$d"
deps=$d/release/deps
for mode in rows changed; do
    out=$d/$mode
    mkdir "$out"
    src=$p/rows.rs
    if [[ "$mode" == changed ]]; then
        sed 's/application\/json/application\/jsom/' "$src" > "$out/rows.rs"
        src=$out/rows.rs
    fi
    flags=(--edition=2021 -O -C overflow-checks=yes --out-dir "$out" -L dependency="$deps")
    rustc +1.95.0 "${flags[@]}" --remap-path-prefix="$out=control" -C codegen-units=16 --crate-type=rlib \
        --extern http=$(echo "$deps"/libhttp-*.rlib) --extern bytes=$(echo "$deps"/libbytes-*.rlib) \
        --extern myinner=$(echo "$deps"/libmyinner-*.rlib) "$src"
    rustc +1.95.0 "${flags[@]}" --crate-type=staticlib -C codegen-units=5 -C lto=thin \
        --extern tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib) --extern rows="$out/librows.rlib" \
        research/work-items/RE-012-info-margin-rows-115/top.rs
    (cd "$out" && ar x libtop.a $(ar t libtop.a | grep '^top\.rows'))
done
(cd "$d" && sha256sum {rows,changed}/top.rows*.o >rows.sha256)
