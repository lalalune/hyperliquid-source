#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-007-risk-spot-debit
map=src/node115-base/src/l1_map.rs
# Recorded, not pinned: the comparison fails if an edit reaches the compiled bodies.
sha256sum "$map"
mkdir -p work/keyed-debit
out=$(mktemp -d work/keyed-debit/XXXXXXXX)
rustc +1.95.0 -vV
for i in a b array; do
    d="$out/$i"
    dep=work/ob-deps-${i/array/a}/release/deps
    jem=("$dep"/libtikv_jemallocator-*.rlib)
    test "${#jem[@]}" = 1
    mkdir -p "$d/debit"
    cp "$base"/{track,fixtures}.rs "$p/split.rs" "$d/"
    sed 's/    pub fn entry(/    #[inline(always)]\n    pub fn entry(/' "$map" >"$d/map.rs"
    if [[ $i == array ]]; then
        sed -i 's/state.write(key);/std::hash::Hash::hash(key, \&mut state);/' "$d/split.rs"
    fi
    (cd "$d" && sha256sum track.rs fixtures.rs split.rs map.rs)
    args=(--edition=2024 -O -Coverflow-checks=yes -Ccodegen-units=16 "$d/track.rs"
          -Ldependency="$dep" --extern tikv_jemallocator="${jem[0]}")
    # Helpers come from the first object, the debit from one without local ThinLTO.
    rustc +1.95.0 "${args[@]}" --crate-type=lib --emit=obj --out-dir "$d"
    rustc +1.95.0 "${args[@]}" --crate-type=lib --emit=obj --out-dir "$d/debit" -Clto=off
    if [[ $i != array ]]; then
        rustc +1.95.0 "${args[@]}" --test -o "$d/tests"
        "$d/tests" --test-threads=1 | sed 's/; finished in .*$//'
    fi
done
python3 -B "$p/verify.py" "$out" "$@"
