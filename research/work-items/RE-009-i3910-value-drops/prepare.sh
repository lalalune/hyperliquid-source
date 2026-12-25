#!/usr/bin/env bash
# Keep Cargo's offline lock resolution entirely in the supplied work directory.
set -euo pipefail
export CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true
root="$PWD"
p=research/work-items
v="$p/RE-009-node115-archive-value-ownership"
m="$p/RE-009-i3910-archive-cleanup"
j="$p/RE-009-node115-archive-joins"
packet="$(cd "$(dirname "$0")" && pwd)"
mkdir "${1:?supply a fresh workspace}"
work="$(cd "$1" && pwd)"
mkdir -p "$work/study/$v" "$work/study/$j" "$work/study/$m"
cp "$v"/Cargo.{toml,lock} "$work/study/$v/"
cp "$j/probe.rs" "$work/study/$j/"
cp "$m/maps.rs" "$work/study/$m/"
ln -s "$root/src" "$work/study/src"
cd "$work/study"
sha256sum "$v/Cargo.lock"
cargo +1.95.0 metadata --offline --manifest-path "$v/Cargo.toml" --format-version 1 >/dev/null
test "$(sha256sum "$v/Cargo.lock" | cut -d' ' -f1)" = d920f18f12ec317a8cb366873f0c484597e959426ce7828f215b3b7df75fbeb1
bash "$packet/rebuild.sh" "$work/objects"
cd "$root"
python3 -B "$packet/capture.py" "$work/objects"
