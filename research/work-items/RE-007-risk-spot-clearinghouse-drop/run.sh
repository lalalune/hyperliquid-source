#!/bin/bash
set -euo pipefail
parent=research/work-items/RE-007-risk-spot-clearinghouse-dispatch
# Reuse the dispatcher's locked build through its type library.
# Its $0 is this script, so it picks up this packet's entry.rs.
grep -qx 'for variant in a c b d; do' "$parent/run.sh"
source <(sed '/^for variant in /,$d' "$parent/run.sh")
for variant in a b inner uses; do
    case "$variant" in
        a|b) flags=(--cfg inner --cfg uses) ;;
        *) flags=(--cfg "$variant") ;;
    esac
    mkdir "$out/$variant"
    rustc +1.95.0 "${args[@]}" --extern state="$out/libstate.rlib" -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-import-instr-limit=75 "${flags[@]}" --out-dir "$out/$variant" "$out/probe.rs"
done
sed '/^fn main()/,$d' "$h/b/src/main.rs" >"$out/user.rs"
cat "$p/user.rs" >>"$out/user.rs"
for variant in first second negative; do
    flags=(--cfg days)
    if [[ $variant == negative ]]; then flags=(); fi
    mkdir "$out/$variant"
    rustc +1.95.0 "${args[@]}" -Ccodegen-units=1 --extern state="$out/libstate.rlib" -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-import-instr-limit=75 "${flags[@]}" --out-dir "$out/$variant" "$out/user.rs"
done
python3 -B "$p/verify.py" "$out" "$@"
