set -eu
src=$(dirname "$0")
out=$1
d=work/locks10/release/deps
r=work/ray12/release/deps
mkdir "$out"
echo 'fn main(){ probe::retain(); }' > "$out/driver.rs"
cp "$src/view.rs" "$out/probe.rs"
opts=()
case ${2:-selected} in
    selected) ;;
    hidden) opts=(-Zdefault-visibility=hidden);;
    wider) sed -i 's/Option<(Vec<u8>, u64)>/Option<(Vec<u8>, u64)>, u64/;s/Snapshot(value, Some(pair))/Snapshot(value, Some(pair), stamp)/;s/== 40/== 48/' "$out/probe.rs";;
    *) exit 2;;
esac
flags=(-L "dependency=$r" --remap-path-prefix="$out=inner" --edition=2024 -C opt-level=3
    -C codegen-units=4 -C overflow-checks=yes -C save-temps --out-dir "$out"
    -L "dependency=$d" -L "dependency=$out")
RUSTC_BOOTSTRAP=1 rustc +1.95.0 --crate-name probe "${opts[@]}" --crate-type rlib \
    -C embed-bitcode=yes -C relocation-model=pic "${flags[@]}" \
    --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" \
    --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/probe.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin -C linker=true \
    --extern "probe=$out/libprobe.rlib" "$out/driver.rs"
