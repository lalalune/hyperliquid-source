#!/bin/bash
set -eu
for x in "$@"; do
 case "$x" in
 */seqmap_json_visitors-*.rcgu.o) cp "$x" "$SAVE/";;
 esac
done
exec cc -Wl,--warn-unresolved-symbols "$@"
