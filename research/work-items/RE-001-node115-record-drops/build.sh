set -eu
p=$(dirname "$0")
lib=$1/reader/release/deps
jem=("$lib"/libtikv_jemallocator-*.rlib)
test "${#jem[@]}" = 1 && test -f "${jem[0]}" || exit 1
for units in 16 2; do
    out=$2/$units
    mkdir -p "$out"
    flags=(-O -Ccodegen-units="$units" -Coverflow-checks=yes --edition=2024)
    rustc +1.95.0 "${flags[@]}" --crate-type rlib --crate-name dep "$p/dep.rs" --out-dir "$out"
    rustc +1.95.0 "${flags[@]}" -Clto=thin -Csave-temps --crate-type=cdylib --out-dir "$out" \
        --extern dep="$out/libdep.rlib" --extern "tikv_jemallocator=${jem[0]}" -L "dependency=$lib" "$p/record.rs"
    if [ "$units" = 2 ]; then
        out=$2/rows
        mkdir -p "$out"
        rustc +1.95.0 "${flags[@]}" --cfg rows -Clto=thin -Csave-temps --crate-type=cdylib --out-dir "$out" \
            --extern dep="$2/2/libdep.rlib" --extern "tikv_jemallocator=${jem[0]}" -L "dependency=$lib" "$p/record.rs"
    fi
done
lib=$3/release
bytes=("$lib"/deps/libbytes-*.rlib)
test "${#bytes[@]}" = 1 && test -f "${bytes[0]}" || exit 1
mkdir -p "$2/engine"
rustc +1.95.0 --edition=2024 -O -Ccodegen-units=16 -Coverflow-checks=yes \
    --cfg engine -Clto=thin -Csave-temps -Cllvm-args=-inline-threshold=200 \
    --crate-type=cdylib --out-dir "$2/engine" --extern dep="$2/16/libdep.rlib" \
    --extern "tikv_jemallocator=$lib/libtikv_jemallocator.rlib" --extern "bytes=${bytes[0]}" \
    -L "dependency=$lib/deps" "$p/record.rs"
