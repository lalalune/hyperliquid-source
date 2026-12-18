set -euo pipefail
src=$(dirname "$0")
lib=$1/release/deps
out=$2
mkdir "$out"
opts=()
case ${3:-selected} in
    selected) ;;
    control) opts+=(--cfg early_error) ;;
    *) exit 2 ;;
esac
args=()
for name in anyhow restore_words tikv_jemallocator; do
    paths=("$lib/lib$name"-*.rlib)
    test "${#paths[@]}" = 1 && test -f "${paths[0]}" || exit 2
    args+=(--extern "$name=${paths[0]}")
done
rustc +1.95.0 --crate-name probe -C symbol-mangling-version=v0 --edition=2024 "$src/probe.rs" \
  -C opt-level=3 -C llvm-args=-threads=4 -C overflow-checks=yes -C codegen-units=16 \
  -C lto=thin -C linker=true --out-dir "$out" -L dependency="$lib" -C save-temps \
  "${args[@]}" "${opts[@]}"
