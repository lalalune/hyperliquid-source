#!/usr/bin/env bash
# Build the probe of RE-012-node115-ip-semaphore-constructor with ProfiledMutex appended.
# Usage: build.sh OUT (a new directory). Writes OUT/probe-bin and the control OUT/direct-bin.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=$here/../RE-012-node115-ip-semaphore-constructor
out=$1
mkdir -p "$out"
mkdir "$out/probe"
cp -R "$base"/Cargo.toml "$base"/Cargo.lock "$base"/net-utils "$base"/observer-layout "$base"/src "$out/probe/"
src=$(cd "$here/../../../src" && pwd)
sed -i "s|\.\./\.\./\.\./src|$src|g" "$out/probe/Cargo.toml" "$out/probe/observer-layout/Cargo.toml"
sed -i "s|\.\./$src|$src|g" "$out/probe/observer-layout/Cargo.toml"
cat "$here/site_name.rs" >> "$out/probe/observer-layout/src/lib.rs"
cp "$here/main.rs" "$out/probe/src/main.rs"
cp "$out/probe/net-utils/src/ip_semaphore.rs" "$out/ip_semaphore.rs"
cd "$out/probe"
export CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0 RUSTFLAGS='--cfg node115_observer_layout'
build() {
    cat "$out/ip_semaphore.rs" "$here/$2" > net-utils/src/ip_semaphore.rs
    cargo +1.95.0 rustc --offline --locked --release --bin ip-semaphore-constructor -- \
        --remap-path-prefix=src/../net-utils=net_utils -Clink-arg=-Wl,--emit-relocs
    cp "$out/target/release/ip-semaphore-constructor" "$out/$1"
}
build probe-bin profiled_mutex.rs
build direct-bin profiled_mutex_direct.rs
