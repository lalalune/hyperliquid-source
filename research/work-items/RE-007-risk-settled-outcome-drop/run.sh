#!/bin/bash
set -euo pipefail
parent=research/work-items/RE-007-risk-spot-clearinghouse-dispatch
# Reuse only the locked model and build setup, with this directory's entry.rs.
grep -qx 'for variant in a c b d; do' "$parent/run.sh"
source <(sed '/^for variant in /,$d' "$parent/run.sh")
for variant in first second three sixteen; do
    case "$variant" in
        three) units=3 ;;
        sixteen) units=16 ;;
        *) units=4 ;;
    esac
    mkdir "$out/$variant"
    rustc +1.95.0 "${args[@]}" -Ccodegen-units="$units" --extern state="$out/libstate.rlib" -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-import-instr-limit=75 --out-dir "$out/$variant" "$out/probe.rs"
done
python3 -B "$p/verify.py" "$out" "$@"
