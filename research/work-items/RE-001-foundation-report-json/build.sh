set -euo pipefail
if [ "$#" -ne 2 ]; then
    echo "usage: $0 <arg1> <arg2>" >&2
    exit 2
fi
h=work/s18pb
deps="$2"/x86_64-unknown-linux-gnu/release/deps
out=work/report-build-$1
mkdir -p "$out"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -Csymbol-mangling-version=v0 -Ccodegen-units=16 --target x86_64-unknown-linux-gnu -L dependency="$deps" -L dependency="$2"/release/deps --out-dir "$out")
externs=()
for lib in serde rmp rmp_serde alt_u256 indexmap rustc_hash hashbrown serde_json bytes; do
 r=("$deps"/lib"$lib"-*.rlib)
 test "${#r[@]}" = 1
 externs+=(--extern "$lib=${r[0]}")
done
rustc +1.95.0 --crate-name alt_state_decode "$h/l/src/lib.rs" --crate-type lib "${flags[@]}" "${externs[@]}"
jem=("$deps"/libtikv_jemallocator-*.rlib)
rustc +1.95.0 --crate-name alt_state_decode_bin -Cextra-filename=-probe "$h/b/src/main.rs" --crate-type bin "${flags[@]}" -Clto=thin -Csave-temps --extern "alt_state_decode=$out/libalt_state_decode.rlib" --extern "tikv_jemallocator=${jem[0]}"
d=work/report-obj-$1/x86_64-unknown-linux-gnu/release/deps
mkdir -p "$d"
cp "$out"/alt_state_decode_bin*.alt_state_decode.alt_state_decode.*.rcgu.o.rcgu.o "$d/"
