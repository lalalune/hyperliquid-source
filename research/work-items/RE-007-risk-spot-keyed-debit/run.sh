#!/bin/bash
set -euo pipefail
p=$(dirname "$0")
base=research/work-items/RE-007-risk-spot-debit
map=src/node115-base/src/l1_map.rs
echo "078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf  $map" | sha256sum -c -
mkdir -p work/risk-oracle-batch
cargo +1.95.0 build --locked --offline --release -j 4 --manifest-path src/node115-risk-spot-keyed-refresh/Cargo.toml --target-dir work/risk-oracle-batch/target >work/risk-oracle-batch/deps.log 2>&1
dep=work/risk-oracle-batch/target/release/deps
jem=("$dep"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1
out=$(mktemp -d work/keyed-debit.XXXXXXXX)
rustc +1.95.0 -vV
for i in a b array; do
    d="$out/$i"
    mkdir "$d"
    cp "$base"/{track,fixtures}.rs "$p/split.rs" "$d/"
    sed 's/    pub fn entry(/    #[inline(always)]\n    pub fn entry(/' "$map" >"$d/map.rs"
    if [[ $i == array ]]; then
        sed -i 's/state.write(key);/std::hash::Hash::hash(key, \&mut state);/' "$d/split.rs"
    fi
    (cd "$d" && sha256sum track.rs fixtures.rs split.rs map.rs)
    args=(--edition=2024 -O -Coverflow-checks=yes "$d/track.rs")
    rustc +1.95.0 "${args[@]}" --crate-type=lib --emit=obj --out-dir "$d" \
        -Ccodegen-units=16 -Ldependency="$dep" --extern tikv_jemallocator="${jem[0]}"
    if [[ $i == a ]]; then
        rustc +1.95.0 "${args[@]}" --test -o "$d/tests"
        "$d/tests" --test-threads=1 | sed 's/; finished in .*$//'
    fi
done
python3 -B "$p/verify.py" "$out" "$@"
