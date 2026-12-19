#!/usr/bin/env bash
set -euo pipefail
out=${1:?new directory below work}
mkdir "$out"
prior=research/work-items/RE-004-event-route-115
base=research/work-items/RE-004-node115-schedule-request
(cd "$prior" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 build --locked --offline -j 4 --release --manifest-path "$base/Cargo.toml" --target-dir "$out/deps"
d="$out/deps/release/deps"
chrono=("$d"/libchrono-*.rlib)
test "${#chrono[@]}" = 1
# Three 248-byte routes followed by the 176-byte output writer.
sed -e 's/\[u64; 32\]/[u64; 22]/g;s/sink: \[0; 32\]/sink: [0; 22]/' -e '/assert_eq!(size_of::<Event>/i\        assert_eq!(size_of::<State>(), 920);' "$prior/forward.rs" >"$out/forward.rs"
flags=(--edition 2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16
       -L "dependency=$d" --extern "chrono=${chrono[0]}")
rustc +1.95.0 "${flags[@]}" --test "$out/forward.rs" -o "$out/tests"
"$out/tests" --test-threads=1
rustc +1.95.0 --crate-name route "${flags[@]}" -Clto=thin -Cllvm-args=-threads=1 -Csave-temps -Cembed-bitcode=yes --out-dir "$out" "$out/forward.rs"
