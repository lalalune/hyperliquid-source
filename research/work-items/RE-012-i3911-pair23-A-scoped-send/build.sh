#!/usr/bin/env bash
# Compile Linux x86-64 objects only. No link and no target execution.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
w=${1:?new work directory}
mkdir "$w"
w=$(cd "$w" && pwd)
target=x86_64-unknown-linux-gnu
base=research/work-items
prior=$base/RE-012-node115-m-transport-a
v=src/node115-risk-spot-keyed-refresh/vendor
export CARGO_BUILD_JOBS=1
cargo +1.95.0 build --offline --locked --release --target "$target" \
    --manifest-path "$base/RE-012-i3911-a-frame-send/Cargo.toml" --target-dir "$w/deps" -p tokio
deps="$w/deps/$target/release/deps"
t=("$deps"/libtokio-*.rlib)
libc=("$deps"/liblibc-*.rlib)
test "${#t[@]}:${#libc[@]}" = 1:1
common=(rustc +1.95.0 --target="$target" -Coverflow-checks=yes -Clto=thin -Copt-level=3
        --cap-lints allow -Ldependency="$deps")
# Only the Rust bindings and allocator adapter are needed before linking.
adapter=("${common[@]}" --edition=2018 --crate-type=rlib -Ccodegen-units=1
         --out-dir="$w" --extern="libc=$libc" --cfg 'feature="background_threads_runtime_support"')
"${adapter[@]}" --cfg prefixed --crate-name=tikv_jemalloc_sys "$v"/tikv-jemalloc-sys-*/src/lib.rs
"${adapter[@]}" --crate-name=tikv_jemallocator --extern="tikv_jemalloc_sys=$w/libtikv_jemalloc_sys.rlib" \
    "$v"/tikv-jemallocator-*/src/lib.rs
roots=("${common[@]}" --edition=2021 -Ccodegen-units=2 --extern="tokio=$t")
"${roots[@]}" --crate-type=rlib --crate-name=messages --out-dir="$w" \
    "$base/RE-008-node115-consensus-identity-batch-17/source/messages.rs"
build_send() {
    local dir=$w/$1
    mkdir "$dir"
    cp "$prior/probe.rs" "$dir/probe.rs"
    cp "$2" "$dir/channel.rs"
    # -Zno-link retains cross-crate ThinLTO without the final Linux link.
    RUSTC_BOOTSTRAP=1 "${roots[@]}" -Zno-link --emit=llvm-ir,link --crate-type=bin \
        --extern="tikv_jemallocator=$w/libtikv_jemallocator.rlib" -Ldependency="$w" \
        --crate-name=probe --extern="messages=$w/libmessages.rlib" --out-dir="$dir" \
        -Cllvm-args=-inline-threshold=275 -Cllvm-args=-memssa-check-limit=2 "$dir/probe.rs"
}
build_send scoped "$p/channel.rs"
if [[ ${2:-} != repeat ]]; then
    build_send unscoped "$prior/channel.rs"
    build_send live src/net-utils/src/channel.rs
    build_send implicit "$base/RE-012-i3911-metered-send/channel.rs"
fi
