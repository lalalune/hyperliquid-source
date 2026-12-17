#!/usr/bin/env bash
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
mkdir -p work/rlp
tmp=$(mktemp -d work/rlp/build.XXXXXX)
(
cd "$tmp"
while read -r hash crate; do
    archive="../$crate.crate"
    if [[ ${1:-} == --fetch && ! -f $archive ]]; then
        curl -fsSL "https://static.crates.io/crates/${crate%-*}/$crate.crate" -o "$archive"
    fi
    echo "$hash  $archive" | sha256sum -c -
    tar xf "$archive"
done <<'PINS'
24671b1f62edcf0f9b62994c7bf72cd621a04a4b99f5020ece1a647b40e2f103 alloy-rlp-0.3.16
776dfebd015e2d8732c684a2c71003674ccb49457b539b9e82151ba38e96dd7c bytes-1.12.2
a6ff0c4adba2abdcd9fb5829ae5f4394c06f8585ed283a9ba79aa33763c802e1 alloy-consensus-2.1.1
PINS
rustc +1.95.0 -V
r=(rustc +1.95.0 --edition 2021 -O -C overflow-checks=yes -L .)
"${r[@]}" --crate-type lib --cfg 'feature="std"' --crate-name bytes bytes-1.12.2/src/lib.rs
"${r[@]}" --crate-type lib --cfg 'feature="std"' --crate-name alloy_rlp alloy-rlp-0.3.16/src/lib.rs --extern bytes
"${r[@]}" --crate-type lib --extern alloy_rlp --emit=obj "$packet/probe.rs"
"${r[@]}" --extern alloy_rlp "$packet/vectors.rs"
)
python3 "$packet/verify.py" "$tmp"
