#!/bin/sh
# C compiler for build scripts whose objects are not compared: preprocessing and probes are real, a compiled object is empty.
out= c=
for a in "$@"; do
    [ "$prev" = -o ] && out=$a
    [ "$a" = -c ] && c=1
    prev=$a
done
[ -n "$c" ] && [ -n "$out" ] && echo | exec gcc -x c -c - -o "$out"
exec gcc "$@"
