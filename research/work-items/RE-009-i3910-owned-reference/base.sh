set -euo pipefail
out=$(realpath -m "$1")
d=$(realpath "$2"/release/deps)
mkdir -p "$out"
cd "$out"
flags=(--edition=2024 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=16 -L "dependency=$d" -L "dependency=$out")
flags+=(--extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)")
extra=()
if [[ "${3:-}" == pie ]]; then extra+=(-Crelocation-model=pie); fi
rustc +1.95.0 "${flags[@]}" "${extra[@]}" --crate-name base --crate-type rlib -Clinker-plugin-lto base/src/lib.rs
flags+=(--extern "base=$out/libbase.rlib")
rustc +1.95.0 "${flags[@]}" --crate-name db --crate-type rlib -Clinker-plugin-lto db/src/lib.rs
flags+=(--extern "db=$out/libdb.rlib")
rustc +1.95.0 "${flags[@]}" --crate-name owned -Clto=thin -Csave-temps -Crelocation-model=pie -Clink-arg=-Wl,--emit-relocs link.rs
nm -S --defined-only owned | grep -E 'OwnedDbDir3new|Registration6strict|Registration.*Drop|ArcInner.*OwnedDbDir|4base.*BUILD_MODE'|cut -c1-145
