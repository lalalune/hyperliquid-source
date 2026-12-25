#!/bin/sh
# build.sh OUT: the six builds of plan.json; all object files end up in OUT/objs.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1/objs"; out=$(cd "$1" && pwd); rm -f "$out"/objs/*
run() { name=$1; units=$2; shift 2; [ $# -gt 0 ] || set -- "$name"
  c=; for x in "$@"; do c="$c --cfg $x"; done; sh "$here/harness/b.sh" "$out/work" "$units" $c
  for f in "$out"/work/objs/*; do mv "$f" "$out/objs/$name-$(basename "$f")"; done; }
run order 5
run fee default
run block 16
run oracle default
run row 4
run small default fee policy row triple
