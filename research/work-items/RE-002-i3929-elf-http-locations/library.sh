#!/usr/bin/env bash
set -eu
lib=$(rustc +1.95.0 --print target-libdir)
here=$(dirname "$0")
out="$1/library"
mkdir "$out"
for crate in std core alloc; do
  archive=("$lib"/lib"$crate"-*.rlib)
  test "${#archive[@]}" = 1
  member=$(ar t "$archive" | grep '\.o$')
  ar p "$archive" "$member" >"$out/$crate.o"
done
for opt in 0 3; do
  rustc +1.95.0 --edition=2021 --crate-type=lib --emit=obj -Copt-level="$opt" \
    -Cdebug-assertions=no -Coverflow-checks=yes "$here/library.rs" -o "$out/probe$opt.o"
done
