set -eu
out=$1
d=work/locks10/release/deps
p=research/work-items/RE-012-node115-replica-counter-5648a30
src=$(dirname "$0")
mkdir "$out"
echo 'fn main(){ probe::retain(); }' > "$out/driver.rs"
sed -n '/^pub struct Snapshot/,/^macro_rules! reader/{ /^macro_rules! reader/d; p; }' "$p/greeting.rs" |sed '1i#[repr(C)]'|sed 's/Arc<u64>/Arc<Live>/' >"$out/probe.rs"
sed -i 's/Empty(\[u64; 3\])/Empty(u64,[u64;2])/' "$out/probe.rs"
cat "$src/view.rs"  >>"$out/probe.rs"
cp "$src/calls.rs" "$out/calls.rs"
opts=()
case ${2:-live} in
    live) ;;
    snapshot) opts=(--cfg snapshot_probe);;
    tail) opts=(--cfg snapshot_probe --cfg no_return);;
    early) sed -i '/^pub fn writer/i#[inline]' "$out/calls.rs";;
    acquire) sed -i 's/Ordering::Relaxed/Ordering::Acquire/' "$out/calls.rs";;
    array) sed -i 's/Empty(u64,\[u64;2\])/Empty([u64;3])/;s/Empty(a, \[b, c\])/Empty([b,c,a])/' "$out/probe.rs";;
    late) sed -i 's/let tracking = \&l.tracking;//;s/(tracking, delay)/(\&l.tracking, delay)/' "$out/probe.rs";;
    *) exit 2;;
esac
r=work/ray12/release/deps
flags=(-L "dependency=$r" --remap-path-prefix="$out=inner" --edition=2024 -C opt-level=3 -C codegen-units=4 -C overflow-checks=yes -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$out")
lib=(--crate-type rlib -C embed-bitcode=yes -C relocation-model=pic)
rustc +1.95.0 --crate-name calls "${lib[@]}" "${flags[@]}" "$out/calls.rs"
RUSTC_BOOTSTRAP=1 rustc +1.95.0 --crate-name probe "${opts[@]}" -Zdefault-visibility=hidden "${lib[@]}" "${flags[@]}" \
 --extern "rayon_core=$(echo "$r"/librayon_core-*.rlib)" --extern "calls=$out/libcalls.rlib" --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/probe.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin -C linker=true --extern "probe=$out/libprobe.rlib" "$out/driver.rs"
nm -SC "$out"/driver.probe*.o | grep -E ' [tT] probe::(snapshot|live)$'
