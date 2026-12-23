#!/bin/bash
# Retain compiler-produced, post-ThinLTO units. No executable is linked.
set -eu
for arg in "$@"; do
    case "$arg" in
        *alt_state_decode.*rcgu.o.rcgu.o) cp -- "$arg" "$OBJECTS/" ;;
    esac
done
