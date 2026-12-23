#!/usr/bin/env bash
# Same Rust as fixed. Check the raw-table version named in the four target locations.
set -euo pipefail
export CARGO_BUILD_JOBS=1
export RUSTFLAGS="--remap-path-prefix=$PWD=."
target=x86_64-unknown-linux-gnu
root=${1:?pass the existing baseline build directory}
[[ $root == work/* ]]
for build in one two; do
    out=$root/$build
    test -f "$out/fixed/main.o"
    mkdir "$out/vendor"
    cp -R src/node115-risk-book-chain/src "$out/vendor/"
    cp src/node115-risk-book-chain/Cargo.lock "$out/vendor/"
    sed -e "s|../node115-risk-spot-hold-release/vendor/hashbrown-0.15.4|$PWD/src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2|" \
        -e "s|../node115-risk-spot-hold-release/vendor/|$PWD/src/node115-risk-spot-hold-release/vendor/|g" \
        src/node115-risk-book-chain/Cargo.toml > "$out/vendor/Cargo.toml"
    manifest=$out/vendor/Cargo.toml
    cargo +1.95.0 update --quiet --offline --manifest-path "$manifest" --package hashbrown --precise 0.15.2
    sed 's/^version = "0.15.4"$/version = "0.15.2"/' src/node115-risk-book-chain/Cargo.lock | cmp - "$out/vendor/Cargo.lock"
    cargo +1.95.0 rustc --quiet --offline --locked --release --target "$target" \
        --manifest-path "$manifest" --target-dir "$out/vendor/target" -- -Clinker=/usr/bin/true
    cp "$out/fixed/main.rs" "$out/vendor/"
    (
        cd "$out/vendor"
        deps=target/$target/release/deps
        maps=("$deps"/libindexmap-*.rlib)
        [[ ${#maps[@]} == 1 && -f ${maps[0]} ]]
        rustc +1.95.0 --target "$target" --edition=2021 --emit=obj \
            -L "dependency=$deps" --extern "indexmap=${maps[0]}" --extern ext=../libext.rlib \
            -Copt-level=3 -Ccodegen-units=1 -Coverflow-checks=yes main.rs
    )
    printf 'compiled %s/vendor\n' "$build"
done
