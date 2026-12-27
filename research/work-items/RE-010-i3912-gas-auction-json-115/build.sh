#!/usr/bin/env bash
# Run at repository root. Keep the same source, dependencies and target as the original attempt.
set -euo pipefail
base=research/work-items/RE-010-node115-action-wire-open-readers/gas
out=$1
mkdir "$out"
cp -r "$base/harness" "$out/harness"
printf '\n[profile.release.package.family_b]\nopt-level = 2\n' >>"$out/harness/Cargo.toml"
cp "$base/build.sh" "$out/build.sh"
HL_ROOT="$PWD" bash "$out/build.sh" "$out/build"
