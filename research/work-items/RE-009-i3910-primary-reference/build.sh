#!/usr/bin/env bash
# Run from the repository root on x86_64-unknown-linux-gnu with an offline Cargo cache.
set -euo pipefail
name=${1:?fresh build name under work}
[[ "$name" != */* && "$name" != "." && "$name" != ".." ]]
out=$PWD/work/$name
mkdir -p work
mkdir "$out"
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
P=research/work-items/RE-009-i3910-archive-decoders
A=research/work-items/RE-009-i3910-archive-private-placement
E=research/work-items/RE-009-i3910-entry8
# Retain the prior Rust flags, including the original script's $0 for source paths.
# Snapshot needs only the misc harness. Stop before archive-bin.
bash -c "$(sed -e 's/for variant in evm misc/for variant in misc/' -e '/^# Keep archive-bin/,$d' "$P/build.sh")" "$P/build.sh" "$out"
# Retain every Rust codegen unit from each staticlib before its script removes it.
# No native objects enter either group. Only the primary entry8 variant is needed.
bash -c "$(sed -e '/^    rm probe.a/i\    ar t probe.a | grep -E "^probe[.].*rcgu[.]o$" | xargs ar x probe.a' "$A/build.sh")" "$A/build.sh" "$out/store"
bash -c "$(sed -e 's/^for variant in primary .*/for variant in primary; do/' -e '/^        rm probe.a/i\        ar t probe.a | grep -E "^probe[.].*rcgu[.]o$" | xargs ar x probe.a' "$E/build.sh")" "$E/build.sh" "$name-entry8"
mv "$out-entry8" "$out/entry8"
here=$(cd "$(dirname "$0")" && pwd)
bash "$here/coin.sh" "$name"
bash "$here/join.sh" "$out"
