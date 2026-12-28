#!/usr/bin/env bash
# Keep the post-ThinLTO objects for both drivers without linking an executable.
set -euo pipefail
count=0
for obj in "$@"; do
    case "$obj" in
        *split.split.*.rcgu.o|*probe.probe.*.rcgu.o)
            cp "$obj" "$obj.final.o"
            count=$((count+1)) ;;
    esac
done
test "$count" -gt 0
