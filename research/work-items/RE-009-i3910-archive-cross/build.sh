#!/usr/bin/env bash
# Build Rust objects for inspection only. Never link or run the node.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cd "$root"
work=${1:?fresh directory below work}
mkdir "$work"
work=$(cd "$work" && pwd)
unset RUSTFLAGS CARGO_ENCODED_RUSTFLAGS
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
rustc +1.95.0 -Vv
cargo +1.95.0 -V
ar --version | sed -n '1p'
python3 -B -c 'import sys, capstone; print("Python",sys.version.split()[0],"Capstone",capstone.__version__)'
db="$here/../RE-009-i3910-archive-private/Cargo.toml"
evm="$here/../RE-011-node115-evm-block-writers/harness/Cargo.toml"
(
    export CARGO_TARGET_DIR="$work/deps"
    export CARGO_ENCODED_RUSTFLAGS="-Cembed-bitcode=yes"$'\x1f'"-Coverflow-checks=yes"$'\x1f'"--cap-lints=allow"$'\x1f'"--remap-path-prefix=$root=/checkout"
    cargo +1.95.0 build --offline --locked --release -j1 --manifest-path "$db" \
        -p rmp-serde -p serde -p rocksdb -p chrono -p tikv-jemallocator
)
CARGO_TARGET_DIR="$work/evm" cargo +1.95.0 build --offline --locked --release -j1 \
    --manifest-path "$evm" -p evm_ser
while read -r name args; do
    printf 'Building %s (%s)\n' "$name" "$args"
    read -r -a options <<<"$args"
    bash "$here/link.sh" "$work" "$work/$name" "${options[@]}"
done < "$here/cases.txt"
