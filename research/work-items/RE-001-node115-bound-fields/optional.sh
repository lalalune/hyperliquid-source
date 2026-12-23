set -eu
p=$(dirname "$0")
lib=$1/reader/release/deps
out=$2
mkdir -p "$out"
cp research/work-items/RE-004-token-annotation-115/annotation.rs "$out/token.rs"
cp "$p/optional.rs" "$out/"
deps=()
for name in node115_base tikv_jemallocator; do
    files=("$lib"/lib"$name"-*.rlib)
    test "${#files[@]}" = 1 && test -f "${files[0]}" || exit 1
    deps+=(--extern "$name=${files[0]}")
done
rustc +1.95.0 --edition=2024 --crate-type cdylib -O -Coverflow-checks=yes --emit=link -Ccodegen-units=16 -Csave-temps -Clto=thin \
    -L "dependency=$lib" "${deps[@]}" "$out/optional.rs" --out-dir "$out"
