#!/usr/bin/env bash
set -euo pipefail
p=$(dirname "$0")
d=${1:?fresh output path}
[[ "$d" = work/* && ! -e "$d" ]]
mkdir -p "$d"/{main,control,placement,split,wrong}
cp "$p/snapshot.rs" research/work-items/RE-006-i3915-perp-rows/row.rs "$d/"
for mode in main control placement split wrong; do
  flags=()
  units=2
  if [[ $mode = split || $mode = wrong ]]; then
    units=3
    if [[ $mode = wrong ]]; then flags+=(--cfg split --cfg control); fi
  fi
  if [[ $mode = placement ]]; then
    flags=(-Cllvm-args=-tail-dup-placement-aggressive-threshold=2)
  fi
  rustc +1.95.0 --edition 2024 --crate-type rlib -O -Coverflow-checks=yes -Ccodegen-units="$units" \
    "${flags[@]}" --cfg "$mode" --out-dir "$d/$mode" "$d/snapshot.rs"
  (cd "$d/$mode" && ar x libsnapshot.rlib && sha256sum *.o)
done
