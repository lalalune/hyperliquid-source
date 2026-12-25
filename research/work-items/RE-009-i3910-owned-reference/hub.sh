set -euo pipefail
out=$(realpath -m "$1")
n=$2
shift 2
python3 -B hub.py "$REPO" "$out" "$@"
d=$PWD/core/release/deps
b=$PWD/internal
j=$PWD/deps/release/deps
cd "$out"
flags=(--edition=2021 -Copt-level=3 -Coverflow-checks=yes -L "dependency=$out" -L "dependency=$d" -L "dependency=$b" -L "dependency=$j" --extern "db=$b/libdb.rlib")
if [[ "$n" != 0 ]]; then flags+=(-Ccodegen-units="$n"); fi
for name in node115_db global_constants hub_ownership; do
    flags+=(--extern "$name=$(echo "$d"/lib"$name"-*.rlib)")
done
rustc +1.95.0 "${flags[@]}" --crate-name hub --crate-type rlib -Clinker-plugin-lto -Csave-temps hub.rs
rustc +1.95.0 "${flags[@]}" --extern hub=libhub.rlib --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" --crate-name app -Clto=thin -Csave-temps -Clink-arg=-Wl,--emit-relocs app.rs
nm -S --defined-only app|grep -E '3hub7new_hub|BTreeMap.*9from_iter'|cut -c1-145|head -10
