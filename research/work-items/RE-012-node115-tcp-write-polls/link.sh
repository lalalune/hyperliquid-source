#!/bin/sh
# Stand-in linker for static comparison: keeps the post-LTO objects in <output>.objs.
# Nothing is linked or run. Response files (@file) are expanded.
set -e
out=
for a in "$@"; do
  case "$a" in @*) set -- "$@" $(sed 's/^"//; s/"$//' "${a#@}");; esac
done
prev=
objs=
for a in "$@"; do
  [ "$prev" = "-o" ] && out="$a"
  case "$a" in *.o) objs="$objs $a";; esac
  prev="$a"
done
rm -rf "$out.objs"; mkdir -p "$out.objs"
for o in $objs; do cp "$o" "$out.objs/"; done
: > "$out"
