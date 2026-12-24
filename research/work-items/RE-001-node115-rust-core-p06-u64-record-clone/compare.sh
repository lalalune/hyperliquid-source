#!/usr/bin/env bash
# Compare the probe clone (OUT/release/hl, symbol <rec::UntriggeredOrder as core::clone::Clone>::clone) with node115 0x5205190 (1450 B).
# Usage: compare.sh OUT (the build.sh target directory). Prints both lengths and the number of differing normalized
# instruction lines (addresses, rip displacements and symbol names masked). Leaves OUT/t.s and OUT/o.s. Run from the repo root.
set -eu
T=artifacts/node/115/hl-node; O=$1; B=$O/release/hl
set -- $(nm -C -S $B | grep 'rec::UntriggeredOrder as core::clone::Clone>::clone' | awk '{print $1, $2}')
S=0x$1; N=$((0x$2))
norm() { sed -n '8,$p' | cut -f2- | sed -E 's/[0-9a-f]{4,} <[^>]*>/X/; s/rip\+0x[0-9a-f]+/rip+R/; s/#.*//'; }
objdump -d --no-show-raw-insn -M intel --start-address=0x5205190 --stop-address=$((0x5205190+1450)) $T | norm > $O/t.s
objdump -d --no-show-raw-insn -M intel --start-address=$S --stop-address=$((S+N)) $B | norm > $O/o.s
echo "node115 0x5205190 bytes=1450 insns=$(wc -l < $O/t.s)"
echo "probe   $S bytes=$N insns=$(wc -l < $O/o.s)"
echo "differing normalized lines: $(diff $O/t.s $O/o.s | grep -c '^[<>]' || true)"
echo "differing mnemonics: $(diff <(awk '{print $1}' $O/t.s) <(awk '{print $1}' $O/o.s) | grep -c '^[<>]' || true)"
