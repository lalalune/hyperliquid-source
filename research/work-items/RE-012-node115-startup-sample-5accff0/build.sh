# Run at repository root after building the locked startup probe dependencies.
set -euo pipefail
probe=research/work-items/RE-012-node115-startup-end-height-rebuild/probe
lib=$1/release/deps
out=$2
mkdir "$out"
case ${3:-selected} in
    selected) threshold=300 ;;
    low) threshold=225 ;;
    high) threshold=500 ;;
    *) exit 2 ;;
esac
flags=(--edition=2021 -C opt-level=3 -C overflow-checks=on -C llvm-args=-threads=4
       --out-dir "$out" -L "dependency=$lib")
base=("$lib"/libbase-*.rlib)
anyhow=("$lib"/libanyhow-*.rlib)
allocator=("$lib"/libtikv_jemallocator-*.rlib)
test "${#base[@]}${#anyhow[@]}${#allocator[@]}" = 111
rustc +1.95.0 --crate-name node "$probe/node/src/lib.rs" "${flags[@]}" --crate-type lib \
    -C linker-plugin-lto -C codegen-units=16 -C symbol-mangling-version=v0 \
    --extern "base=$base" --extern "anyhow=$anyhow"
rustc +1.95.0 --crate-name hl "$probe/hl/src/main.rs" "${flags[@]}" -C lto=thin \
    -C llvm-args="-inline-threshold=$threshold" -C linker=true -C save-temps \
    --extern "base=$base" --extern "node=$out/libnode.rlib" --extern "tikv_jemallocator=$allocator"
