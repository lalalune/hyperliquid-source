#!/bin/sh
# build.sh OUT: the nine builds of plan.json; all object files end up in OUT/objs. One rustc call each, no cargo, no download.
set -eu
here=$(cd "$(dirname "$0")" && pwd); mkdir -p "$1/objs"; out=$(cd "$1" && pwd); rm -f "$out"/objs/*
rc() { rustc +1.95.0 --edition 2021 -Awarnings -Coverflow-checks=on "$@"; }
# run NAME SOURCE UNITS [flags]; UNITS=default leaves codegen-units unset, which is not the same as 16
run() { name=$1; src=$2; units=$3; shift 3; w=$out/work-$name; rm -rf "$w"; mkdir -p "$w"
  [ "$units" = default ] || set -- "-Ccodegen-units=$units" "$@"
  rc -Copt-level=3 -Csave-temps --crate-name state --out-dir "$w" "$@" "$here/harness/$src.rs"
  for f in "$w"/state.state*; do case $f in *.rcgu.o | *.thin-lto-after-pm.bc) mv "$f" "$out/objs/$name-$(basename "$f")" ;; esac; done
  rm -rf "$w"; }
lto="-Cembed-bitcode=yes -Clto=thin -Clinker=true"
run tiers4 tiers 4 -Clinker=true
run tiers tiers default -Clinker=true
run wire2 wire 2 $lto
run wire wire default $lto
run order2 untriggered 2 $lto --cfg both
run order4 untriggered 4 $lto
run votes3 votes 3 $lto
run votes8 votes 8 $lto
run ring ring208 5 $lto
