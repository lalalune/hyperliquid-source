#!/bin/bash
for a in "$@"; do
 case "$a" in *hl_l1-*.o|*base-*.o) cp "$a" "$TMPDIR/$(basename "$a")";; esac
 if [ "$prev" = -o ]; then touch "$a"; fi
 prev="$a"
done
exit 0
