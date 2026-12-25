#!/usr/bin/env bash
# Build two probes in a fresh directory, retaining rustc objects and link relocations.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base="$here/../RE-012-node115-ip-semaphore-constructor"
site="$here/../RE-012-node115-profiled-mutex-site-constructors"
root=$(cd "$here/../../.." && pwd)
mkdir "${1:?supply a fresh output directory}"
out=$(cd "$1" && pwd)
export CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true
export CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS:-2} RAYON_NUM_THREADS=${RAYON_NUM_THREADS:-2}
# Keep the earlier packet's Cargo paths relative to its temporary copy.
mkdir -p "$out/input/research/work-items/lock"
ln -s "$root/src" "$out/input/src"
lock="$out/input/research/work-items/lock"
cp -R "$base"/{Cargo.toml,Cargo.lock,net-utils,observer-layout,src} "$lock/"
cp "$here/lock.rs" "$lock/src/main.rs"
cat "$site/site_name.rs" >> "$lock/observer-layout/src/lib.rs"
# Use Rust layout for Mutex<()>, and pass the formatted site name by value.
sed -e '/^#\[repr(C)\]$/d' -e 's/name: impl Into<String>/name: String/' \
    -e '/let name = name.into();/d' "$site/profiled_mutex.rs" >> "$lock/net-utils/src/ip_semaphore.rs"
cp -R "$here/harness" "$out/input/router"
rustc +1.95.0 -vV
cargo +1.95.0 --version
(
    cd "$lock"
    export CARGO_TARGET_DIR="$out/lock" RUSTFLAGS="--cfg node115_observer_layout"
    cargo +1.95.0 rustc --offline --locked --release --bin ip-semaphore-constructor -- \
        --remap-path-prefix=src/../net-utils=net_utils -Csave-temps -Ccodegen-units=16 \
        -Cllvm-args=-tail-dup-size=1 -Clink-arg=-Wl,--emit-relocs
)
(
    cd "$out/input/router"
    export CARGO_TARGET_DIR="$out/router" RUSTFLAGS="-Csymbol-mangling-version=v0"
    cargo +1.95.0 rustc --offline --locked --release --bin router_probe -- \
        -Csave-temps -Ccodegen-units=4 -Cllvm-args=-inline-cold-callsite-threshold=100 \
        -Clink-arg=-Wl,--emit-relocs
)
