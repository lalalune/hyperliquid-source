#!/usr/bin/env bash
# Only an offline vendored marker fixture runs.
set -euo pipefail
d=$1
p=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$d"
cp "$p/cases.rs" src/node-runtime/vendor/rmp-0.8.15/src/marker.rs "$d/"
rustc +1.95.0 --edition=2024 "$d/cases.rs" -o "$d/marker-fixture"
"$d/marker-fixture"
