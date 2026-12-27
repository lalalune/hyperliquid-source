#!/usr/bin/env bash
# Rebuild the exchange probe with the published serialization crates.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
items=$root/research/work-items
mkdir "$1"
out=$(cd "$1" && pwd)
cp -R "$items/RE-002-node115-state-sequence-writers/harness" "$out/src"
cp "$here/Cargo.lock" "$out/src/"
cd "$out/src"
archive() {
    local file
    for file in "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$1.crate"; do
        if [[ -f $file && $(sha256sum < "$file" | cut -d' ' -f1) == "$2" ]]; then
            echo "$1 $2"
            mkdir "$3"
            tar -xzf "$file" -C "$3" --strip-components=1
            return
        fi
    done
    echo "Missing pinned archive for $1" >&2
    exit 1
}
archive rmp-serde-1.3.0 52e599a477cf9840e92f2cde9a7189e67b42c57532749bf90aea6ec10facd4db rmp-serde
archive rmp-0.8.15 4ba8be72d372b2c9b35542551678538b562e7cf86c3315773cae48dfbfe7790c rmp-0.8.15
archive indexmap-2.10.0 fe4cd85333e22411419a0bcae1297d25e58c9443848b11dc6a86fefe8c78a661 indexmap-2.10.0
archive serde_json-1.0.152 1741ab7a6cc54a03a89b5d563ed60075c277d9e3cfa73ad0c1f23f23974703c6 serde_json-1.0.152

# Only change the probe manifests. Do not rewrite any crate sources.
sed -i -E "s#\"(\.\./)+(src/)#\"$root/\2#; s#\"(\.\./)+(RE-)#\"$items/\2#" Cargo.toml l/Cargo.toml fu/Cargo.toml
sed -i -E 's#^rmp-serde = .*#rmp-serde = { path = "rmp-serde" }#; s#^rmp = .*#rmp = { path = "rmp-0.8.15" }#; s#^serde_json = .*#serde_json = { path = "serde_json-1.0.152" }#; s#^indexmap = .*#indexmap = { path = "indexmap-2.10.0" }#' Cargo.toml
sed -i 's/0\.8\.14/0.8.15/g;s/2\.7\.1/2.10.0/g;s/1\.0\.154/1.0.152/g' l/Cargo.toml fu/Cargo.toml
snapshot() {
    find rmp-serde rmp-0.8.15 serde_json-1.0.152 indexmap-2.10.0 -type f -print0 |
        LC_ALL=C sort -z | xargs -0 sha256sum
}
snapshot > "$out/archives.sha256"
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/build" CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2}
unset JEMALLOC_OVERRIDE RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER CARGO_ENCODED_RUSTFLAGS
# Keep jemalloc native. Host Clang may emit bitcode newer than rust-lld.
export CC_x86_64_unknown_linux_gnu=gcc CFLAGS_x86_64_unknown_linux_gnu=-fno-lto
export RUSTFLAGS="--cap-lints allow -Clinker-plugin-lto"
mkdir "$out/objects"
rustc +1.95.0 -Vv
cargo +1.95.0 rustc --offline --locked --release --target x86_64-unknown-linux-gnu \
    --manifest-path l/Cargo.toml --config profile.release.lto=false \
    --config profile.release.package.trading_state_encoders.codegen-units=3 \
    --features trading_state_encoders/r-spot --bin trading_state_encoders_one -- \
    -Csymbol-mangling-version=v0 -Copt-level=2 '-Cpasses=cgscc(argpromotion)' \
    "-Clink-arg=-Wl,--mllvm=-trap-unreachable,--mllvm=-no-trap-after-noreturn,--lto-O3,--thinlto-jobs=2,--lto-obj-path=$out/objects/raw.o"
snapshot | cmp "$out/archives.sha256" -
echo "Four published source trees unchanged"
