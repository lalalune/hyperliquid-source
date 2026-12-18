#!/bin/bash
set -euo pipefail
here=$(dirname "$0")
root=$(mktemp -d work/risk-reader-data.XXXXXXXX)
echo "$root" >&2
for part in reference-oracle-messagepack oracle-dispatch spot-clearinghouse-dispatch; do
    p=research/work-items/RE-007-risk-$part
    # Keep the original type edits, feature flags and iterator sets. Share the
    # unchanged locked Cargo dependencies across the three consumer builds.
    sed -e '/^python3 -B .*verify.py/,$d' \
        -e 's|^dep=.*|dep=$root/deps|' \
        -e 's| -Csymbol-mangling-version=v0| --remap-path-prefix=$PWD/src/node-runtime/vendor/rmp-serde-1.3.0=/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde -Csymbol-mangling-version=v0|' \
        -e 's|^cargo +1.95.0 build|if [[ $part == reference-oracle-messagepack ]]; then cargo +1.95.0 build|' \
        -e '/then cargo .*build/s/$/; fi/' \
        -e 's/ -j4 / -j2 /' "$p/run.sh" >"$root/$part.sh"
    part="$part" root="$root" bash -c 'source "$root/$part.sh"; echo "$out" >"$root/$part.dir"' \
        "$p/run.sh" >"$root/$part.log" 2>"$root/$part.err"
done
python3 -B "$here/verify.py" "$root"
