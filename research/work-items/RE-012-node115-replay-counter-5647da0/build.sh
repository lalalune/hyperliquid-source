set -eu
p=research/work-items/RE-001-node115-foundation-bucket-run
out=$1
d=$2
h=$3
t=$4
mkdir "$out"
echo 'fn main(){ probe::retain(); }' > "$out/driver.rs"
sed '/^pub fn retain/,$d; s|../../../src/node115-base/src/bucket_guard/timed.rs|timed.rs|' "$p/probe.rs" > "$out/probe.rs"
cat "$(dirname "$0")/read.rs" >> "$out/probe.rs"
sed 's/inline(never)/inline(always)/' src/node115-base/src/bucket_guard/timed.rs >"$out/timed.rs"
if [[ ${5:-} == direct ]]; then
    sed -i "/    update(ctx);/,+5d; /    counter.count = counter.count.saturating_add(1);/a\\    drop(counter);\\n    out" "$out/probe.rs"
fi
if [[ ${5:-} == nothrow ]]; then
    sed -i "/assert!(mode <= 1);/d" "$out/probe.rs"
fi
if [[ ${5:-} != direct ]]; then
    cat "$(dirname "$0")/related.rs" >>"$out/probe.rs"
    sed -i "s/probe::retain();/probe::retain_readers();/" "$out/driver.rs"
fi
flags=(--remap-path-prefix="$out=reader" --edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$out" -L "dependency=$h" -L "dependency=$t")
lib=(--crate-type rlib -C embed-bitcode=yes -C relocation-model=pic)
rustc +1.95.0 --crate-name guardenv "${lib[@]}" "${flags[@]}" \
 --extern "node115_base=$(echo "$h"/libnode115_base-*.rlib)" --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" "$p/guardenv.rs"
RUSTC_BOOTSTRAP=1 rustc +1.95.0 --crate-name probe -Zdefault-visibility=hidden "${lib[@]}" "${flags[@]}" \
 --extern "guardenv=$out/libguardenv.rlib" --extern "chrono=$(echo "$t"/libchrono-*.rlib)" \
 --extern "parking_lot=$(echo "$d"/libparking_lot-*.rlib)" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$out/probe.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin -C linker=true \
 --extern "probe=$out/libprobe.rlib" "$out/driver.rs"
nm -SC "$out"/driver*probe*.o | grep -E 'probe::(read|dispatch|Output)'
