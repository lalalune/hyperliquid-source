#!/usr/bin/env bash
set -eu
root=$1
j=$2
for units in 5 6; do
    out="$root/$units"
    mkdir -p "$out"
    cat > "$out/driver.rs" <<'RS'
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() { std::hint::black_box(paths::numeric_paths as fn(_, _, _) -> _); }
RS
    flags=(--edition=2024 -C opt-level=3 -C codegen-units="$units" -C overflow-checks=yes
       -C save-temps --out-dir "$out" -L "dependency=$j")
    rustc +1.95.0 --crate-name paths --crate-type rlib "${flags[@]}" -C embed-bitcode=yes \
    -C relocation-model=pic src/node115-base/src/numeric_paths.rs
    rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin \
    --extern "tikv_jemallocator=$(echo "$j"/libtikv_jemallocator-*.rlib)" \
    --extern "paths=$out/libpaths.rlib" "$out/driver.rs"
done
