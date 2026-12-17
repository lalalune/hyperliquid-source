set -eu
p=research/work-items/RE-001-node115-foundation-scheduled
d=$2
out=$1
mkdir -p "$out"
t=$3
rustc +1.95.0 --crate-name sched --edition=2024 -C opt-level=3 -C overflow-checks=yes -C relocation-model=pie -C codegen-units=16 -C lto=thin -C save-temps --out-dir "$out" -L "dependency=$d" -L "dependency=$t" --extern "tokio=$(echo "$t"/libtokio-*.rlib)" --extern "tikv_jemallocator=$(echo "$d"/libtikv_jemallocator-*.rlib)" "$p/driver.rs"
