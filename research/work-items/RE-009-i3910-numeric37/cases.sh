#!/usr/bin/env bash
set -euo pipefail
d=$1
p=$(cd "$(dirname "$0")" && pwd)
# Only these new pure Rust unit tests run. No node or ThinLTO driver runs.
for units in 5 6;do
  rustc +1.95.0 --edition=2024 --test "$p/cases.rs" --extern "paths=$d/paths/$units/libpaths.rlib" -o "$d/cases-$units"
  "$d/cases-$units" --test-threads=1
done
