set -euo pipefail
src=$(dirname "$0")
lib=$1/release/deps
out=$2
mkdir "$out"
case ${3:-selected} in
    selected) units=7 ;;
    control) units=8 ;;
    *) exit 2 ;;
esac
# The locked graph has two shlex versions. Use the runtime dependency.
mapfile -t dep < <(grep -l 'shlex-1.3.0/' "$lib"/shlex-*.d)
test "${#dep[@]}" = 1
shlex="$lib/lib$(basename "$dep" .d).rlib"
jemalloc=("$lib"/libtikv_jemallocator-*.rlib)
test "${#jemalloc[@]}" = 1
rustc +1.95.0 --crate-name probe -C symbol-mangling-version=v0 --edition=2024 "$src/probe.rs" \
  -C opt-level=3 -C llvm-args=-threads=4 -C overflow-checks=yes -C codegen-units="$units" \
  -C lto=thin -C linker=true --out-dir "$out" -L dependency="$lib" \
  --extern "shlex=$shlex" --extern "tikv_jemallocator=$jemalloc" -C save-temps
