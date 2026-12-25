#!/usr/bin/env bash
set -eu
mkdir -p "$objects"
for file in "$@"; do
    case "$file" in *.storage_visitors*.rcgu.o) cp "$file" "$objects";;esac
done
test -n "$(find "$objects" -name '*.o' -print -quit)"
if [[ "$role" == typed ]]; then
    python3 -B "$packet/order.py" "$base"
    for order in 00 01 10 11; do
        cc "$@" -Wl,--symbol-ordering-file="$base/order$order" -o "$base/$order.pie"
    done
fi
exec cc "$@"
