#!/usr/bin/env bash
set -euo pipefail
# Use an existing joint build and a fresh output path, both under work/.
p=research/work-items/RE-012-node115-startup-end-height-rebuild
lib=$1/target/release/deps
out=$2
mkdir "$out"
sed '/^fn main()/,$d' "$p/probe/hl/src/main.rs" >"$out/main.rs"
cat >>"$out/main.rs" <<'RS'
fn main() {
    let numeric = black_box("+").parse::<u64>().unwrap_err();
    black_box(&numeric as &dyn std::error::Error);
    black_box(numeric.to_string());
RS
sed -n '/^fn main()/,$p' "$p/probe/hl/src/main.rs" | tail -n +2 >>"$out/main.rs"
base=("$lib"/libbase-*.rlib)
allocator=("$lib"/libtikv_jemallocator-*.rlib)
test "${#base[@]}${#allocator[@]}" = 11
rustc +1.95.0 --crate-name hl "$out/main.rs" --edition=2021 -C opt-level=3 -C overflow-checks=on \
    -C llvm-args=-threads=2 --out-dir "$out" -L "dependency=$lib" -C lto=thin \
    -C llvm-args=-phi-node-folding-threshold=0 -C llvm-args=-inline-threshold=300 \
    -C llvm-args=-inlinecold-threshold=45 -C linker=true -C save-temps \
    --extern "base=$base" --extern "node=$1/joint/libnode.rlib" --extern "tikv_jemallocator=$allocator"
