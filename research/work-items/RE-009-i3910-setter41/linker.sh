#!/usr/bin/env bash
set -eu
for item in "$@"; do
    case "$item" in
        *clone_maps.clone_maps.*.rcgu.o) cp "$item" "$SELECTED/" ;;
    esac
done
exec gcc -B"$RUST_LD" -fuse-ld=lld "$@" "$ALLOCATOR"
