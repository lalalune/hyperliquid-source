set -eu
dir=$1
out=$2
triple=x86_64-unknown-linux-gnu
d=$dir/$triple/release/deps
args=()
for k in serde alloy_primitives serde_json; do
    f=("$d"/lib"$k"-*.rlib)
    test "${#f[@]}" = 1 && test -f "${f[0]}"
    args+=(--extern "$k=${f[0]}")
done
other=$3
flags=(--cfg io)
if [ "${4:-normal}" = control ]; then flags=(); fi
f=("$other"/$triple/release/deps/libtikv_jemallocator-*.rlib)
args+=(--extern "tikv_jemallocator=${f[0]}" -L dependency="$other/$triple/release/deps")
mkdir "$out"
rustc +1.95.0 --edition=2021 --target="$triple" -Copt-level=3 -Clto=thin -Coverflow-checks=on -Csave-temps -Csymbol-mangling-version=v0 --out-dir "$out" -L dependency="$d" -L dependency="$dir/release/deps" "${args[@]}" "${flags[@]}" -Ccodegen-units=2 --crate-name fixed_read "$(dirname "$0")/read.rs"
