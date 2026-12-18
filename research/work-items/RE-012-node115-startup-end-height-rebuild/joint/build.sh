#!/usr/bin/env bash
# From the repository root, give a fresh directory under work/.
set -euo pipefail
root=research/work-items/RE-012-node115-startup-end-height-rebuild
out=${1:?output directory}
bash "$root/exits/build.sh" "$out"
lib=$out/target/release/deps
base=("$lib"/libbase-*.rlib)
anyhow=("$lib"/libanyhow-*.rlib)
allocator=("$lib"/libtikv_jemallocator-*.rlib)
test "${#base[@]}${#anyhow[@]}${#allocator[@]}" = 111
compile() {
    local dir=$out/$1
    shift
    mkdir "$dir"
    local flags=(--edition=2021 -C opt-level=3 -C overflow-checks=on -C llvm-args=-threads=2
                 --out-dir "$dir" -L "dependency=$lib")
    rustc +1.95.0 --crate-name node "$root/probe/node/src/lib.rs" "${flags[@]}" --crate-type lib \
        -C linker-plugin-lto -C codegen-units=16 -C symbol-mangling-version=v0 \
        --extern "base=$base" --extern "anyhow=$anyhow"
    rustc +1.95.0 --crate-name hl "$root/probe/hl/src/main.rs" "${flags[@]}" -C lto=thin \
        -C llvm-args=-phi-node-folding-threshold=0 "$@" -C linker=true -C save-temps \
        --extern "base=$base" --extern "node=$dir/libnode.rlib" --extern "tikv_jemallocator=$allocator"
}
compile joint -C llvm-args=-inline-threshold=300 -C llvm-args=-inlinecold-threshold=45
if [[ ${2:-} == controls ]]; then
    compile default
    compile hot -C llvm-args=-inline-threshold=300
fi
