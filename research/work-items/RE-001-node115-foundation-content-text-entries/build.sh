#!/usr/bin/env bash
set -eu
out=$1
deps=$2
base=research/work-items/RE-001-foundation-oracle-scalar
stage="$out-src"
mkdir "$stage"
mkdir "$stage/src"
cp "$base/build.sh" "$stage/"
cp "$base/src/main.rs" "$(dirname "$0")/src/lib.rs" "$stage/src/"
bash "$stage/build.sh" "$out" "$deps" "${3:-4}"
