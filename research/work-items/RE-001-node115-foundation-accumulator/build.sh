set -eu
w=$(dirname "$0")
d=$1
for units in 1 16; do
out=$2/$units
mkdir -p "$out"
cp src/node115-base/src/cadence.rs "$out/cadence.rs"
cp src/node115-base/src/accumulator.rs "$out/accumulator.rs"
cp "$w/agg-lib.rs" "$out/measured.rs"
flags=(--edition=2024 -C opt-level=3 -C overflow-checks=yes -C codegen-units=$units -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$out")
lib=(--crate-type rlib -C relocation-model=pic -C embed-bitcode=yes --extern "node115_base=$(echo "$d"/libnode115_base-*.rlib)" --extern "chrono=$(echo "$d"/libchrono-*.rlib)")
echo 'fn main(){ observer::retain() }' > "$out/driver.rs"
rustc +1.95.0 "${flags[@]}" "${lib[@]}" "$w/streams.rs"
rustc +1.95.0 "${flags[@]}" "${lib[@]}" --extern "streams=$out/libstreams.rlib" "$out/measured.rs"
rustc +1.95.0 "${flags[@]}" "${lib[@]}" "$w/metric.rs"
rustc +1.95.0 --crate-name observer --extern "metric=$out/libmetric.rlib" "${flags[@]}" "${lib[@]}" --extern "measured=$out/libmeasured.rlib" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$w/agg-driver.rs"
rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin --extern "observer=$out/libobserver.rlib" "$out/driver.rs"
done
