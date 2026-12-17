set -euo pipefail
p=$(dirname "$0")
s=src/node115-oracle-nested-keys/src
o=$1
mkdir "$o"
rustc -V
objdump -V | head -1
python3 -V
git show "e26f94411a178cc4f1ede94ac69d082ac5e83c24:$s/dispatch.rs" > "$o/dispatch.rs"
sha256sum "$s"/{lib,native_filter}.rs
sha256sum "$o/dispatch.rs" | cut -d" " -f1 | sed "s|$|  $s/dispatch.rs|"
sha256sum "$p"/*.rs tools/re007_oracle_sum_115.py
for mode in base inline; do
    d=$o/$mode
    mkdir "$d"
    cp "$s"/{lib,native_filter}.rs "$o/dispatch.rs" "$d/"
    cat "$p/roots.rs" >>"$d/lib.rs"
    if [[ $mode == inline ]]; then
        sed -i '/fn next(\&mut self) -> Option<Self::Item>/i\    #[inline(always)]' "$d/lib.rs"
        sed -i '/fn next_match/i\    #[inline(always)]' "$d/native_filter.rs"
    fi
    rustc --edition=2024 --crate-type=rlib --crate-name node115_oracle_nested_keys "$d/lib.rs" -O -Cembed-bitcode=yes -Coverflow-checks=yes -o "$d/libkeys.rlib"
    rustc --edition=2024 "$p/probe.rs" --extern node115_oracle_nested_keys="$d/libkeys.rlib" -O -Csave-temps -Clto=thin -Coverflow-checks=yes -o "$d/probe"
done
python3 "$p/compare.py" "$o"
