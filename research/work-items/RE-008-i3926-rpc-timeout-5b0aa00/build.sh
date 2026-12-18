#!/usr/bin/env bash
set -eu
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "$1")
source_dir=research/work-items/RE-008-node115-consensus-identity-batch-18/source
mkdir "$out"
echo "adb52e9ef0beca4a79183eda8304bef9b51247dc1c98f7a84578f3cc4ed1ee25  src/net-utils/Cargo.lock" | sha256sum -c -
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build -j4 --release --offline --locked --manifest-path src/net-utils/Cargo.toml \
    --features channels --target-dir "$out/target"
sed -n '/^use std::alloc/,/^static ALLOC:/p' "$source_dir/channels.rs" | sed '/^use tokio/d' >"$out/alloc.rs"
cd "$out"
deps="$out/target/release/deps"
tokio=("$deps"/libtokio-*.rlib)
test "${#tokio[@]}" = 1
for v in probe longer single; do
    mkdir "$v"
    cat alloc.rs "$packet/timeout.rs" >"$v/main.rs"
    case "$v" in
        longer) sed -i 's/; 5\]/; 6]/g' "$v/main.rs";;
        single) sed -i '/(String, Vec<Box<T>>, String)/d' "$v/main.rs";;
    esac
    (cd "$v" && rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes \
        -Ldependency="$deps" --extern tokio="${tokio[0]}" -Cpanic=unwind \
        -Ccodegen-units=1 -Clink-arg=-Wl,--unresolved-symbols=ignore-all --emit=obj,link main.rs)
done
