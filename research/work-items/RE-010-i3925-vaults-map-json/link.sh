#!/bin/bash
set -eu
for x in "$@"; do
 case "$x" in
 */alt_state_decode_bin-*.rcgu.o) cp "$x" "$SAVE/";;
 esac
done
exec cc "$@"
