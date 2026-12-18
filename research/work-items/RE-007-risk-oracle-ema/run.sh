#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
oracle=research/work-items/RE-007-risk-oracle-dispatch
root=$(mktemp -d work/risk-ema.XXXXXXXX)
echo "$root" >&2
# Keep the complete Oracle model, iterator sets and locked Cargo graph.
sed -e '/^python3 -B .*verify.py/,$d' \
    -e 's|^dep=.*|dep=$root/deps|' \
    -e 's| -Csymbol-mangling-version=v0| --remap-path-prefix=$PWD/src/node-runtime/vendor/serde_core-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core -Csymbol-mangling-version=v0|' \
    -e 's/ -j4 / -j3 /' "$oracle/run.sh" >"$root/build.sh"
root="$root" bash -c 'source "$root/build.sh"; echo "$out" >"$root/dir"' "$oracle/run.sh"
python3 -B "$p/verify.py" "$(cat "$root/dir")" "$@"
