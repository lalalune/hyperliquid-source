#!/bin/bash
set -eu
for x in "$@"; do
 case "$x" in
 */family_b_bin-*.rcgu.o) cp "$x" "$SAVE/";;
 esac
done
exec cc -Wl,--warn-unresolved-symbols "$@"
