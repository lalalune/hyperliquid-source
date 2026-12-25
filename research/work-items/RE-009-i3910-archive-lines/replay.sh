#!/usr/bin/env bash
# Keep the original consumer, compiler helpers and input digests together.
set -euo pipefail
p=research/work-items/RE-009-i3910-archive-lines
base=812a59632269232567982c2a0b0e8c8db74c7ee4
export GIT_NO_LAZY_FETCH=1 CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0
mkdir -p work
temp=$(mktemp -d "$PWD/work/archive-lines.XXXXXXXX")
trap 'rm -rf -- "$temp"' EXIT
mapfile -t items < <(cut -c67- "$p/inputs.sha256" | grep '^research/work-items/' | cut -d/ -f1-3 | sort -u)
git archive "$base" -- src tools "${items[@]}" | tar -x -C "$temp"
cp -R "$p" "$temp/research/work-items/"
ln -s "$PWD/artifacts" "$temp/artifacts"
mkdir -p "$temp/work"
if test -f work/const-hex-1.14.0.crate; then
    cp work/const-hex-1.14.0.crate "$temp/work/"
fi
cd "$temp"
sha256sum --quiet -c "$p/inputs.sha256"
python3 -B -u "$p/build.py" "$@"
