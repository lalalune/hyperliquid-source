#!/bin/sh
# Capture the main crate after cross-crate ThinLTO. No executable is linked.
set -eu
count=0
for arg in "$@"; do
    case "$arg" in
        *split.split.*.rcgu.o)
            cp "$arg" "$arg.final.o"
            count=$((count+1)) ;;
    esac
done
test "$count" -gt 0
