#!/usr/bin/env bash
# RE-011 #3922, #115. Build the probe and the direct-name negative control. Neither is run.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=$here/../RE-012-node115-ip-semaphore-constructor
site=$here/../RE-012-node115-profiled-mutex-site-constructors
src=$(cd "$here/../../../src" && pwd)
mkdir -p "$1"
out=$(cd "$1" && pwd)
mkdir "$out/probe"
cp -R "$base"/{Cargo.toml,Cargo.lock,net-utils,observer-layout,src} "$out/probe/"
cd "$out/probe"
sed -i "s|\.\./\.\./\.\./src|$src|g" Cargo.toml
sed -i "s|\.\./\.\./\.\./\.\./src|$src|g" observer-layout/Cargo.toml
cat "$site/site_name.rs" >> observer-layout/src/lib.rs
cp "$here/limiter_profile.rs" src/main.rs
cp "$src/evm-rpc/src/"{limiter,permit_pools}.rs src/
export CARGO_TARGET_DIR="$out/target" CARGO_INCREMENTAL=0 RUSTFLAGS='--cfg node115_observer_layout'
for mode in profile direct; do
    model=profiled_mutex.rs
    if [[ "$mode" == direct ]]; then model=profiled_mutex_direct.rs; fi
    cat "$base/net-utils/src/ip_semaphore.rs" "$site/$model" > net-utils/src/ip_semaphore.rs
    cargo +1.95.0 rustc --offline --locked --release --bin ip-semaphore-constructor -- \
        --remap-path-prefix=src/../net-utils=net_utils -Clink-arg=-Wl,--emit-relocs -Csave-temps
    cp "$out/target/release/ip-semaphore-constructor" "$out/$mode"
    if [[ "$mode" == profile ]]; then
        mkdir "$out/objects"
        cp "$out"/target/release/deps/ip_semaphore_constructor-*.ip_semaphore_constructor.*.rcgu.o "$out/objects/"
    fi
done
