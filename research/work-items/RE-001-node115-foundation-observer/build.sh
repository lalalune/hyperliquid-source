#!/usr/bin/env bash
set -eu
root=$1
j=$2
for units in 16; do
    out="$root/$units"
    mkdir -p "$out"
    cat > "$out/driver.rs" <<'RS'
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    std::hint::black_box(stats::observer::ObserverStats::record as fn(&mut stats::observer::ObserverStats, u64, f64, fn() -> chrono::NaiveDateTime) -> Option<stats::observer::Report>);
    std::hint::black_box(stats::observer::deadline as fn(_, _) -> _);
}
RS
    cat > "$out/stats.rs" <<'RS'
pub mod cadence {
    pub use node115_base::cadence::duration_from_seconds;
}
#[path = "observer.rs"]
pub mod observer;
RS
    cp src/node115-base/src/bucket_guard/observer.rs "$out/observer.rs"
    flags=(--edition=2024 -C opt-level=3 -C codegen-units="$units" -C overflow-checks=yes
        -C llvm-args=-inline-threshold=205 -C save-temps --out-dir "$out" -L "dependency=$j" --extern "chrono=$(echo "$j"/libchrono-*.rlib)")
    rustc +1.95.0 --crate-name stats --crate-type rlib "${flags[@]}" \
        -C embed-bitcode=yes -C relocation-model=pic --extern "node115_base=$(echo "$j"/libnode115_base-*.rlib)" "$out/stats.rs"
    rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
        --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" \
        --extern "stats=$out/libstats.rlib" "$out/driver.rs"
done
