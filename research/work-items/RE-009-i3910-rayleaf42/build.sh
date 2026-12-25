#!/usr/bin/env bash
# Repository root. Fresh scratch. Compile only, without a final link.
set -euo pipefail
d=$(realpath "$1")
out=$(realpath -m "$2")
w=research/work-items
p=$w/RE-009-i3910-rayleaf42
b=$d/blake3/release
c=$d/chrono/release
export RAYON_NUM_THREADS=1 PYTHONDONTWRITEBYTECODE=1
mkdir "$out"
rustc +1.95.0 -vV
flags=(+1.95.0 -Copt-level=3 -Coverflow-checks=true -Awarnings --remap-path-prefix="$PWD=/src" --remap-path-prefix="$out=/probe")
args=("${flags[@]}" --edition=2021 --crate-type=lib -Ccodegen-units=1 -L "dependency=$b/deps" -L "dependency=$c/deps" --out-dir "$out")
rustc "${args[@]}" --extern "blake3=$b/libblake3.rlib" --extern "chrono=$c/libchrono.rlib" --crate-name leaves --emit=link,obj "$p/values.rs"
rustc "${args[@]}" --extern "blake3=$b/libblake3.rlib" --emit=link,obj "$p/construct.rs"
rustc "${args[@]}" --extern "leaves=$out/libleaves.rlib" --extern "construct=$out/libconstruct.rlib" --emit=obj "$p/leaf.rs"
python3 -B "$p/generate.py" "$out"
for cfg in maps lists small; do
    extra=()
    target=$cfg
    if [[ "$cfg" == small ]]; then target=lists; extra+=(--cfg small_payload); fi
    dst="$out/$cfg"
    mkdir "$dst"
    rustc "${flags[@]}" --edition=2024 "${extra[@]}" --crate-name root --out-dir "$dst" "$w/RE-002-node115-elf-root-$target/root.rs"
    modes=(plain pair)
    if [[ $target == lists ]]; then modes+=(forced);fi
    for mode in "${modes[@]}"; do
        mkdir "$dst/$mode"
        source="$out/$target.rs"
        if [[ "$mode" != plain ]]; then source="$out/${target}_$mode.rs";fi
        rustc "${flags[@]}" --edition=2024 "${extra[@]}" -Clto=thin -Ccodegen-units=16 --crate-name "$target" \
           --extern "root=$dst/libroot.rlib" --emit=obj --out-dir "$dst/$mode" "$source"
    done
done
mkdir "$out/linked"
rustc "${flags[@]}" --edition=2021 -Ccodegen-units=16 -Clto=thin --emit=obj \
    -Csymbol-mangling-version=v0 -L "dependency=$b/deps" --extern "blake3=$b/libblake3.rlib" \
    --out-dir "$out/linked" "$p/constructor_main.rs"
(cd "$out";sha256sum *.rs *.o */*/*.o linked/*.o)
