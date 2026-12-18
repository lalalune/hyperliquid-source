#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
# Reuse the same locked model and hashbrown Location remap.
setup=research/work-items/RE-007-risk-spot-result/run.sh
source <(sed '/^dispatch=/,$d' "$setup")
p=$(dirname "$0")
cat "$p/entry.rs" >>"$out/probe.rs"
args+=(--edition=2021 --target x86_64-unknown-linux-gnu -Copt-level=3 -Ccodegen-units=16 -Coverflow-checks=yes -A unused)
for model in plain optional; do
    mkdir "$out/$model"
    if [[ $model == optional ]]; then
        sed -i 's/pub frozen_users: BTreeSet<User>,/pub frozen_users: Option<BTreeSet<User>>,/' "$out/src/trackers.rs"
    fi
    rustc +1.95.0 "${args[@]}" -Cembed-bitcode=yes --crate-type=rlib --crate-name state "$out/src/lib.rs" --out-dir "$out/$model"
    builds=(control)
    if [[ $model == optional ]]; then builds=(a b low); fi
    for variant in "${builds[@]}"; do
        limit=87
        if [[ $variant == low ]]; then limit=75; fi
        mkdir "$out/$variant"
        rustc +1.95.0 "${args[@]}" --extern state="$out/$model/libstate.rlib" -Clto=thin -Csave-temps -Clinker=true -Cllvm-args=-import-instr-limit="$limit" --out-dir "$out/$variant" "$out/probe.rs"
    done
done
python3 -B "$p/verify.py" "$out" "$@"
