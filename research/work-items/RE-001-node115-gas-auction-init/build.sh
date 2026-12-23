#!/bin/bash
set -eu
d=${1:?new output directory under work}
mkdir "$d"
cp "$(dirname "$0")/probe.rs" "$d"
opts=(--edition=2024 --crate-type=lib --emit=obj -Copt-level=3 -Coverflow-checks=yes)
rustc +1.95.0 "${opts[@]}" "$d/probe.rs" -o "$d/borrow.o"
rustc +1.95.0 "${opts[@]}" --cfg by_value "$d/probe.rs" -o "$d/value.o"
