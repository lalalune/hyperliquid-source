#!/usr/bin/env bash
# RE-009 #3910. Offline Rust code generation only.
set -euo pipefail
p=$(cd "$(dirname "$0")" && pwd)
t=$(dirname "$p")
out=${1:?fresh output directory}
mkdir "$out"
out=$(cd "$out" && pwd)
export RAYON_NUM_THREADS=1 CARGO_BUILD_JOBS=1
rustc +1.95.0 -vV
common=(+1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=true)
maps="$t/RE-009-i3923-abci-root-maps-wave2-115"
root="$t/RE-002-node115-elf-root-maps"
mkdir "$out/maps"
rustc "${common[@]}" --crate-name root --out-dir "$out" "$root/root.rs"
rustc "${common[@]}" -Clto=thin -Ccodegen-units=16 --extern "root=$out/libroot.rlib" \
  --emit=obj --out-dir "$out/maps" "$maps/maps.rs"
loop="$t/RE-009-node115-abci-field-loops"
sed '/^#\[inline(never)\]/,$d' "$t/RE-002-node115-elf-root-groups/groups.rs" >"$out/groups.rs"
cat "$loop/group.rs" >>"$out/groups.rs"
for stem in normal swapped; do
  sed '/^#\[cfg(small_payload)\]/,$d' "$loop/fixed.rs" >"$out/fixed.rs"
  cat "$p/$stem.rs" >>"$out/fixed.rs"
  (cd "$out" && rustc "${common[@]}" -Ccodegen-units=1 -Cllvm-args=-inline-threshold=50 \
      --crate-type=lib --emit=obj -o "$stem.o" fixed.rs)
done
(cd "$out" && sha256sum normal.o swapped.o)
# Keep the natural optimizer result as a negative build. The DSE limit is
# an experiment on the four helper bodies only, not an inferred node flag.
rustc "${common[@]}" -Ccodegen-units=1 --emit=obj -o "$out/steps.o" "$p/steps.rs"
rustc "${common[@]}" -Ccodegen-units=1 -Cllvm-args=-dse-memoryssa-defs-per-block-limit=0 \
  --emit=obj -o "$out/retained.o" "$p/steps.rs"
(cd "$out" && sha256sum steps.o retained.o)
