#!/usr/bin/env bash
# Copy rustc's post-ThinLTO sections. No final executable.
set -eu
for arg in "$@"; do
    case "$arg" in
        *paths*.paths*.rcgu.o|*liner*.liner*.rcgu.o|*state*.state*.rcgu.o)
            cp "$arg" "$SELECTED/" ;;
    esac
done
