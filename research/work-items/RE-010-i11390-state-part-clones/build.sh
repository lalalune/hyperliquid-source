#!/bin/sh
# build.sh OUT: the three builds of plan.json; all object files end up in OUT/objs.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1/objs"; out=$(cd "$1" && pwd); rm -f "$out"/objs/*
run() { name=$1; units=$2; sh "$here/harness/b.sh" "$out/work" "$units" --cfg "$name"
  for f in "$out"/work/objs/*; do mv "$f" "$out/objs/$name-$(basename "$f")"; done; }
run order 5
run fee default
run block 16
