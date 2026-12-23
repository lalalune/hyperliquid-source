#!/bin/bash
set -eu
p=$(dirname "$0")
mkdir -p work
tmp=$(mktemp -d work/orderbook033.XXXXXX)
trap 'rm -rf "$tmp"' EXIT
child=src/node115-priority-three/gate-scaler/src/lib.rs
echo "402bc79ab0a8db7d748c33a27bca674fa1ff1fcaee5ee993b6ffc972857db73b  $child" | sha256sum -c -
rustc +1.95.0 --version
readelf --version | head -1
python3 "$p/verify.py"
rustc +1.95.0 --edition 2024 --crate-type rlib --crate-name node115_gate_scaler "$child" -o "$tmp/libnode115_gate_scaler.rlib"
rustc +1.95.0 --edition 2024 --test "$p/ratio.rs" --extern node115_gate_scaler="$tmp/libnode115_gate_scaler.rlib" -o "$tmp/tests"
"$tmp/tests" --test-threads=1
