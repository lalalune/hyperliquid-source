set -eu
out=$1
d=$2
mkdir -p "$out"
triple=x86_64-unknown-linux-gnu
rows=research/work-items/RE-001-node115-foundation-json-user-quantities
dep=$d/$triple/release/deps
flags=(--edition=2021 --target "$triple" -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Ccodegen-units=16 -L dependency="$dep" -L dependency="$d/release/deps" -Cembed-bitcode=yes)
rust=(rustc +1.95.0 "${flags[@]}")
use_libs(){
    libs=()
    for k in "$@"; do
        a=("$dep"/lib"$k"-*.rlib)
        test "${#a[@]}" = 1 && test -f "${a[0]}" || exit 1
        libs+=(--extern "$k=${a[0]}")
    done
}
if [ "$#" = 2 ]; then
    use_libs serde alt_state_decode
    "${rust[@]}" --crate-name row_reads --crate-type rlib "${libs[@]}" "$rows/src/lib.rs" --out-dir "$out"
fi
for src in src/global-constants/vendor/serde_json-1.0.152 src/node-runtime/vendor/serde_json-1.0.154; do
    dest=$out/${src##*.}
    mkdir "$dest"
    use_libs itoa memchr serde_core zmij
    "${rust[@]}" --crate-name serde_json --crate-type rlib "${libs[@]}" --cfg 'feature="std"' --cfg 'feature="raw_value"' --cfg 'feature="unbounded_depth"' --cfg 'fast_arithmetic="64"' --remap-path-prefix="$src=/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json" "$src/src/lib.rs" --out-dir "$dest"
    if [ "$#" = 2 ]; then
        use_libs serde alt_state_decode tikv_jemallocator
        "${rust[@]}" -Clto=thin -Csave-temps --crate-name row_reads "${libs[@]}" --extern row_reads="$out/librow_reads.rlib" --extern serde_json="$dest/libserde_json.rlib" "$rows/src/main.rs" --out-dir "$dest"
    else
        use_libs serde alloy_primitives
        other=$3/$triple/release/deps
        jem=("$other"/libtikv_jemallocator-*.rlib)
        "${rust[@]}" -Clto=thin -Csave-temps -Ccodegen-units=2 --cfg io --crate-name fixed_read "${libs[@]}" --extern tikv_jemallocator="${jem[0]}" -L dependency="$other" --extern serde_json="$dest/libserde_json.rlib" research/work-items/RE-001-node115-foundation-block-hash-reader/read.rs --out-dir "$dest"
    fi
done
