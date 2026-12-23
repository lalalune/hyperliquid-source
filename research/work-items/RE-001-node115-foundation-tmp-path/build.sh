#!/usr/bin/env bash
# Run from the repository root with an ignored, fresh output directory.
set -euo pipefail
packet=$(dirname "$0")
root=$1
mkdir -p "$root"
root=$(cd "$root" && pwd)
for lib in node115-base global-constants reg; do
    manifest="src/$lib/Cargo.toml"
    if [[ $lib == reg ]]; then
        manifest="$packet/../RE-001-node115-foundation-registration-retry/Cargo.toml"
    fi
    CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$root/$lib" CARGO_PROFILE_RELEASE_LTO=thin \
        CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true \
        cargo +1.95.0 build --release --offline --locked --manifest-path "$manifest"
done
one() {
    local files=("$1"/lib"$2"-*.rlib)
    [[ ${#files[@]} == 1 && -f "${files[0]}" ]] || exit 1
    printf '%s' "${files[0]}"
}
h=$root/node115-base/release/deps
g=$root/global-constants/release/deps
r=$root/reg/release/deps
flags=(-C opt-level=3 -C overflow-checks=yes -C codegen-units=16 --edition=2024
       -L "dependency=$h" -L "dependency=$g" -L "dependency=$r"
       --extern "node115_base=$(one "$h" node115_base)"
       --extern "global_constants=$(one "$g" global_constants)"
       --extern "anyhow=$(one "$h" anyhow)")
for field in cham_dir home_dir code_dir; do
    out="$root/$field"
    mkdir -p "$out"
    sed "s/STATIC_CONFIG.cham_dir/STATIC_CONFIG.$field/" "$packet/fu.rs" > "$out/fu.rs"
    echo 'pub mod fu;' > "$out/lib.rs"
    rustc +1.95.0 --crate-type rlib --crate-name base "${flags[@]}" --out-dir "$out" "$out/lib.rs"
    # Retain the relocatable objects. No executable is produced by this probe.
    rustc +1.95.0 --crate-name pt "${flags[@]}" --out-dir "$out" --extern "base=$out/libbase.rlib" \
        --extern "tikv_jemallocator=$(one "$r" tikv_jemallocator)" \
        -C save-temps -C lto=thin -C linker=true -C llvm-args=-threads=1 "$packet/main.rs"
done
