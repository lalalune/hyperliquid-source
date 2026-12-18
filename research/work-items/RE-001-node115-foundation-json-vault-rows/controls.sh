#!/usr/bin/env bash
# Four single-source controls in an isolated copy. Run from the repository root.
set -euo pipefail
packet=$(dirname "$0")
out=work/"${1:?fresh control directory name}"
mkdir "$out"
mkdir "$out/src"
cp "$packet"/{Cargo.lock,Cargo.toml,build.sh} "$out/"
sed -i 's@../RE-008@../../research/work-items/RE-008@g;s@../../../src/@../../src/@g' "$out/Cargo.toml"
for mode in windows set map neither; do
    cp "$packet"/src/*.rs "$out/src/"
    case "$mode" in
        windows) sed -i 's/rows.array_windows().any(|\[a, b\]| a.0 == b.0)/rows.windows(2).any(|w| w[0].0 == w[1].0)/' "$out/src/lib.rs" ;;
        set) sed -i '/^    black_box($/,/^    );/d' "$out/src/main.rs" ;;
        map) sed -i '/btree_set::IntoIter/d' "$out/src/main.rs" ;;
        neither) sed -i '/btree_set::IntoIter/d;/^    black_box($/,/^    );/d' "$out/src/main.rs" ;;
    esac
    bash "$out/build.sh" "$out/target" >&2
    python3 -B "$packet/replay.py" --ablation "$mode" "$out/target"
done
