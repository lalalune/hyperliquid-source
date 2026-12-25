#!/bin/bash
set -eu
p=$(realpath "$(dirname "$0")")
h=$PWD/research/work-items/RE-012-i3921-margin-table-query-297c430/harness
export CARGO_TARGET_DIR=$PWD/work/074-build
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -A warnings"
cargo +1.95.0 build --manifest-path src/node115-info-margin-table-view/b/Cargo.toml --offline --release --locked -j2 --bin recon -q
d=$CARGO_TARGET_DIR/release/deps
mkdir -p "$CARGO_TARGET_DIR/join"
cd "$CARGO_TARGET_DIR/join"
rm -f top.*.rcgu.o
compile() { rustc +1.95.0 --edition=2021 -O -C overflow-checks=yes -C symbol-mangling-version=v0 -A warnings -L dependency="$d" "$@"; }
compile --crate-type=rlib "$h/err.rs"
compile --crate-type=rlib -C codegen-units=32 "$p/projection.rs" --extern info_margin_table=$(echo "$d"/libinfo_margin_table-*.rlib)
for mode in full prefix; do
    mkdir -p "$mode"
    rm -f "$mode"/top.*.rcgu.o
    flags=()
    if [ "$mode" = prefix ]; then flags=(--cfg prefix_only); fi
    compile --crate-type=rlib -C codegen-units=8 "${flags[@]}" "$p/state.rs" \
        --extern projection=libprojection.rlib --extern err=liberr.rlib \
        --extern info_margin_table=$(echo "$d"/libinfo_margin_table-*.rlib)
    compile -C codegen-units=5 -C lto=thin -C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all \
        --crate-type=bin "$h/top.rs" --extern state=libstate.rlib -L . \
        --extern tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)
    mv top.*.rcgu.o "$mode/"
done
