#!/bin/sh
# rustc linker substitute. Keep only the layout crate's post-ThinLTO objects.
set -eu
for file in "$@"; do
    case "$file" in
        *main.lib.lib*.o) cp "$file" "saved/${file##*/}" ;;
    esac
done
