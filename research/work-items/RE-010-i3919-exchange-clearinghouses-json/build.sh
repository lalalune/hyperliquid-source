#!/bin/bash
# Give each configuration an empty Cargo target and its own copy of the MIT probe.
set -euo pipefail
case "$1" in
    work/*/*) ;;
    *) echo "use work/<experiment>/<run>" >&2; exit 2;;
esac
[[ "$1" =~ ^work/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+$ ]]
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0 -C linker=true -Cllvm-args=-threads=2"
for variant in first second; do
    dir="$1-$variant"
    mkdir "$dir"
    cp -R research/work-items/RE-008-fam-a-order-decoders/state "$dir/"
    case "${2:-fields}" in
        fields) patch -s -d "$dir/state" -p1 < "$(dirname "$0")/probe.patch" ;;
        control) ;;
        *) exit 2 ;;
    esac
    features=json,book,exchange,fam_a_decode/sizes
    if [[ $variant == second ]]; then features+=,second; fi
    export CARGO_TARGET_DIR="$PWD/$dir/build"
    (cd "$dir/state" && cargo +1.95.0 build --target x86_64-unknown-linux-gnu --release --locked --offline -j2 \
        -p fam_a_decode_bin --no-default-features --features "$features")
done
