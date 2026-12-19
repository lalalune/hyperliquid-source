set -eu
dir=$1
out=$2
control_args=()
if [[ ${3:-} == control ]]; then control_args+=(--cfg control_io); fi
triple=x86_64-unknown-linux-gnu
d=$dir/$triple/release/deps
args=()
for k in serde alt_state_decode rmp_serde tikv_jemallocator; do
    f=("$d"/lib"$k"-*.rlib)
    test "${#f[@]}" = 1; test -f "${f[0]}"
    args+=(--extern "$k=${f[0]}")
done
mkdir "$out"
rustc +1.95.0 --edition=2021 --target="$triple" -Copt-level=3 -Cembed-bitcode=yes -Coverflow-checks=on -Csymbol-mangling-version=v0 "${control_args[@]}" --crate-type rlib --crate-name empty -L dependency="$d" -L dependency="$dir/release/deps" "${args[@]}" --out-dir "$out" "$(dirname "$0")/visitor.rs"
args+=(--extern "empty=$out/libempty.rlib")
rustc +1.95.0 --edition=2021 --target="$triple" -Copt-level=3 -Clto=thin -Coverflow-checks=on -Csave-temps -Csymbol-mangling-version=v0 --out-dir "$out" -L dependency="$d" -L dependency="$dir/release/deps" "${args[@]}" -Ccodegen-units=1 --cfg walk_second "${control_args[@]}" --crate-name vote_rows "$(dirname "$0")/vote.rs"
