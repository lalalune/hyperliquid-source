#!/usr/bin/env bash
# Offline compiler evidence only. Never execute the linked diagnostic probe.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$here/probe.rs" "$here/../RE-009-i3910-storage-dec24-shell-files/harness/jem_shim.rs" "$tmp/"
cd "$tmp"
rustc +1.95.0 -Vv
python3 -c 'import elftools, sys; print(sys.version, "pyelftools", elftools.__version__)'
for units in 16 1; do
  echo "Compiling with $units CGU"
  flags=(+1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes "-Ccodegen-units=$units" -Cllvm-args='-inline-threshold=275 -import-instr-limit=220 -import-instr-evolution-factor=0.1' -Awarnings)
  mkdir "$units"
  cd "$units"
  rustc "${flags[@]}" --crate-type=rlib --crate-name=jem_shim ../jem_shim.rs
  rustc "${flags[@]}" --crate-name=app -Clto=thin -Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all -Clink-arg=-Wl,--threads=1 --extern jem_shim=libjem_shim.rlib ../probe.rs
  cd ..
done
python3 "$here"/capture.py > fresh.json
sha256sum fresh.json
if [[ -f "$here"/fresh.json ]]; then
  cmp fresh.json "$here"/fresh.json
else
  cp fresh.json "$here"/
fi
python3 "$here"/capture_frames.py > fresh_frames.json
sha256sum fresh_frames.json
if [[ -f "$here"/fresh_frames.json ]]; then
  cmp fresh_frames.json "$here"/fresh_frames.json
else
  cp fresh_frames.json "$here"/
fi
