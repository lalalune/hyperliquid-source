#!/bin/sh
# ThinLTO produces many objects. Save just the two relevant units and never link.
set -eu
for file do
    case "$file" in
        *profiled_locks.profiled_locks.*rcgu.o|*profiled_locks.*rcgu.o)
            names=$(nm "$file")
            if echo "$names" | grep -Eq ' [tT] .*lock5enter'; then
                test ! -f "$OUT"
                cp "$file" "$OUT"
            fi
            if echo "$names" | grep -Eq ' [tT] .*3VecTAhj20_.*6layout7Outcome.*4Drop4drop'; then
                test ! -f "$OUT.inner"
                cp "$file" "$OUT.inner"
            fi;;
    esac
done
test -s "$OUT"
