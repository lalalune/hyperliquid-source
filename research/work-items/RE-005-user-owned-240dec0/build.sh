#!/usr/bin/env bash
set -euo pipefail
out=${1:?new build directory in work}
prior=research/work-items/RE-005-user-abstraction-240dc20
bash "$prior/build.sh" "$out"
d=$out/deps/x86_64-unknown-linux-gnu/release/deps
o=$out/owned
args=(--extern "serde=$o/serde/libserde.rlib" -Ldependency="$o/serde")
for name in num_traits byteorder tikv_jemallocator rmp; do
    libs=("$d"/lib"$name"-*.rlib)
    test "${#libs[@]}" = 1
    args+=(--extern "$name=${libs[0]}")
done
mkdir "$out/tuned"
rustc +1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu --crate-name user_abstraction \
  --cfg owned --remap-path-prefix="$PWD=." --remap-path-prefix="$o=probe" \
  -Ldependency="$d" -Ldependency="$out/deps/release/deps" \
  -Copt-level=3 -Coverflow-checks=on -Ccodegen-units=16 -Clto=thin -Csave-temps \
  -Cllvm-args=-threads=3 -Cllvm-args=-cold-callsite-rel-freq=1 \
  --extern "hex=$o/libhex.rlib" --extern "rmp_serde=$o/librmp_serde.rlib" \
  "${args[@]}" --out-dir "$out/tuned" "$prior/driver.rs"
