#!/bin/sh
set -eu
packet=research/work-items/RE-010-i3912-voteexec-clones
mkdir -p work
tmp=$(mktemp -d "$PWD/work/ee-fold.XXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
rustc -Vv
cargo -V
python3 --version
sha256sum artifacts/node/115/hl-node
rustfmt --edition 2021 --check --config skip_children=true "$packet/clone.rs"
for build in first second; do
    sh "$packet/build.sh" "$tmp/$build"
    python3 "$packet/verify.py" --build "$tmp/$build"
done
python3 tests/test_action_wire_voteexec_clones_115.py -v
