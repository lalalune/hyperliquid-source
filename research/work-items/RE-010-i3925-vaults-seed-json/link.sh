#!/bin/bash
set -eu
for x in "$@"; do
 case "$x" in
 */alt_trading_json_w2_bin-*.rcgu.o) cp "$x" "$SAVE/";;
 esac
done
exec cc "$@"
