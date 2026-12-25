set -eu
src=$(dirname "$0")/names.rs
out=$1
mkdir "$out"
compile() {
    rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=4 \
        --crate-name names --crate-type rlib --emit=obj -Adead_code --out-dir "$1" "$2" "${@:3}"
}
compile "$out" "$src"
mkdir "$out/reuse"
compile "$out/reuse" "$src" --cfg reuse
for limit in 15 400 9 10 2; do
    sub="$out/edge$limit"
    mkdir "$sub"
    if test "$limit" = 2; then
        sed 's/len > 2/len > 1/' "$src" >"$sub/names.rs"
    else
        sed "s/check::<$limit>/check::<$((limit-1))>/" "$src" >"$sub/names.rs"
    fi
    compile "$sub" "$sub/names.rs"
done
