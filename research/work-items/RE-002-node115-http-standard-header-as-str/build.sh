#!/bin/bash
# Compile probe/lib.rs to OUT/probe.o; nothing is run. Usage: build.sh OUTPUT_DIRECTORY.
# One codegen unit, opt-level 3, the flags of the other rustc 1.95.0 probes of this project.
set -euo pipefail
packet=$(realpath "$(dirname "$0")")
out=$(realpath -m "${1:?usage: build.sh OUTPUT_DIRECTORY}")
mkdir -p "$out"
rustc +1.95.0 --edition=2021 -C opt-level=3 -C codegen-units=1 -C overflow-checks=yes -C symbol-mangling-version=v0 \
    --crate-type=rlib --crate-name=probe --emit=obj -o "$out/probe.o" "$packet/probe/lib.rs"
