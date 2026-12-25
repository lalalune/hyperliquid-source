#!/bin/sh
# Stand-in linker for static comparison: keeps the post-LTO objects in <output>.objs.
# Nothing is linked or run. Response files (@file) are expanded.
set -e
# Build scripts (libc, num-traits, ...) must really link and run on the host, which has the same triple.
case "$*" in *build_script_build-*)
  n=$#; i=0; z=
  for a in "$@"; do
    i=$((i+1))
    if [ -n "$z" ]; then set -- "$@" "-Wl,-z,$a"; z=
    else case "$a" in -z) z=1;; --*|-Bstatic|-Bdynamic) set -- "$@" "-Wl,$a";; *) set -- "$@" "$a";; esac; fi
  done
  shift $n
  exec cc "$@";;
esac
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
