#!/bin/bash
# Normalised instruction diff of one built function against a #115 FDE (displacements of 5+ hex digits and call targets blanked).
# usage (repository root): bash nearmiss.sh BINARY DEMANGLED-NAME-SUBSTRING TARGET_VA BYTES
set -u; W=$(mktemp -d)
B=$1; SYM=$2; T=$3; N=$4
a=$(nm -S -C $B | grep -F "$SYM" | head -1 | awk '{print $1" "$2}')
s=$((0x${a% *})); n=$((0x${a#* }))
objdump -d --no-show-raw-insn -M intel --start-address=$s --stop-address=$((s+n)) $B | sed -n '8,$p' | cut -f2- | sed -E 's/0x[0-9a-f]{5,}/X/g; s/[0-9a-f]{6,} <[^>]*>/X/g; s/# .*//' > $W/o.dis
objdump -d --no-show-raw-insn -M intel --start-address=$T --stop-address=$((T+N)) artifacts/node/115/hl-node | sed -n '8,$p' | cut -f2- | sed -E 's/0x[0-9a-f]{5,}/X/g; s/[0-9a-f]{6,} <[^>]*>/X/g; s/# .*//' > $W/t.dis
diff $W/o.dis $W/t.dis
rm -rf "$W"
