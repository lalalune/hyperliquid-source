#!/bin/bash
# Compile only. The final linker is disabled.
set -euo pipefail
p=$(dirname "$0")
retry="$p/../../RE-001-node115-foundation-registration-retry"
root=$1
out=$2
mkdir -p "$out"
if [[ ${3:-} == fresh ]]; then
    for lib in node115-base global-constants reg; do
        manifest="src/$lib/Cargo.toml"
        if [[ "$lib" == reg ]]; then manifest="$retry/Cargo.toml"; fi
        CARGO_BUILD_JOBS=3 CARGO_TARGET_DIR="$PWD/$root/$lib" \
            CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
            cargo +1.95.0 build --locked --release --offline --manifest-path "$manifest"
    done
fi
one() {
    local files=("$1"/lib"$2"-*.rlib)
    [[ ${#files[@]} == 1 && -f "${files[0]}" ]] || exit 2
    printf '%s' "${files[0]}"
}
h=$root/node115-base/release/deps
g=$root/global-constants/release/deps
d=$root/reg/release/deps
flags=(-C opt-level=3 -C codegen-units=16 -C overflow-checks=yes --out-dir "$out" -L "dependency=$d")
rustc +1.95.0 --edition=2021 --crate-name backend --crate-type rlib -A dead_code "${flags[@]}" \
    --extern "chrono=$(one "$d" chrono)" --extern "rand=$(one "$d" rand)" \
    --extern "parking_lot=$(one "$d" parking_lot)" \
    --extern "tikv_jemallocator=$(one "$d" tikv_jemallocator)" "$retry/main.rs"
source="$p/driver.rs"
if [[ ${3:-} == control ]]; then
    sed 's/STATIC_CONFIG.cham_dir/STATIC_CONFIG.home_dir/' "$source" > "$out/driver.rs"
    source="$out/driver.rs"
fi
rustc +1.95.0 --edition=2024 --crate-name daily "${flags[@]}" -L "dependency=$g" -L "dependency=$h" \
    --extern "node115_base=$(one "$h" node115_base)" --extern "chrono=$(one "$h" chrono)" \
    --extern "global_constants=$(one "$g" global_constants)" \
    --extern "backend=$out/libbackend.rlib" \
    --remap-path-prefix="$source=base/src/daily_liner.rs" \
    -C save-temps -C lto=thin -C linker=true "$source"
