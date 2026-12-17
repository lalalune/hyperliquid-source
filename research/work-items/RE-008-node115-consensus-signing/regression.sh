#!/usr/bin/env bash
# Compile only the reconstructed libraries and the comparison driver.
set -euo pipefail
cd "$(dirname "$0")/../../.."
packet=research/work-items/RE-008-node115-consensus-signing
revision=043140db1f03cf49f10d462436a5f385ad28abb3
mkdir -p work
tmp=$(mktemp -d "$PWD/work/consensus-signing.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
mapfile -t crates < <(git show "$revision:src/node115-consensus/Cargo.lock" |
    awk -F'"' '/^name = "node115-/ {print "src/"$2}')
git archive "$revision" "${crates[@]}" | tar -x -C "$tmp"
export CARGO_HOME="$tmp/empty"
probe() {
    local name=$1 manifest=$2 out="$tmp/$1/debug"
    cargo +1.95.0 build --offline --locked --manifest-path "$manifest" --target-dir "$tmp/$name"
    rustc +1.95.0 --edition=2024 "$packet/regression.rs" --cfg "$name" \
        --extern "node115_consensus=$out/libnode115_consensus.rlib" -L "dependency=$out/deps" -o "$tmp/probe"
    echo "$name"
    "$tmp/probe" | tee "$tmp/$name.txt"
}
probe base "$tmp/src/node115-consensus/Cargo.toml"
probe revised src/node115-consensus/Cargo.toml
wire=$(awk -F'\t' '$1=="timeout" {print $2}' "$packet/fixtures.tsv")
printf '%s\n%s\ntc_error=0x09\n' "$wire" "$wire" > "$tmp/expected.txt"
grep -qx 'tc_error=0x02' "$tmp/base.txt"
if grep -qx "$wire" "$tmp/base.txt"; then
    echo "base unexpectedly used the signer-first encoding" >&2
    exit 1
fi
cmp "$tmp/revised.txt" "$tmp/expected.txt"
