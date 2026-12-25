#!/bin/bash
# MIT. Invoke from the checkout root. Only Cargo and compiler tools run.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
d=$1
test -d "$d" && test ! -e "$d/target"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
export CARGO_TARGET_DIR="$d/target" RUSTFLAGS='-C save-temps -C link-arg=-Wl,--emit-relocs'
unset CARGO_ENCODED_RUSTFLAGS
rustc +1.95.0 -Vv
rustc +1.95.0 -Vv | grep -x 'host: x86_64-unknown-linux-gnu' >/dev/null
cargo +1.95.0 -V
for profile in primary direct inline-drop same-location; do
    src="$d/workspace-$profile"
    echo "Building $profile"
    python3 -B "$p/stage.py" "$src" "$profile"
    cargo +1.95.0 build --release --offline --locked -j 1 --manifest-path "$src/Cargo.toml"
    root="$d/target/release"
    exe=$(find "$root/deps" -maxdepth 1 -name 'app-*' -samefile "$root/app")
    test -f "$exe"
    mkdir "$d/$profile"
    cp "$exe".*.o "$d/$profile/"
    nm -SC "$exe" | grep -E 'store::(cleanup|sleep_retry|fu::is_dir)|std::sys::fs::copy|anyhow::.*Error>::(from|msg)'
done
