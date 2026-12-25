#!/bin/bash
# Compile the Rust caller and its ordinary dependencies. No executable link.
set -euo pipefail
p=$(dirname "$0")
retry="$p/../../RE-001-node115-foundation-registration-retry"
root=$1
out=$2
mkdir -p "$out"
if [[ ${3:-} == fresh ]]; then
    for lib in node115-base reg; do
        manifest="src/$lib/Cargo.toml"
        if [[ $lib == reg ]]; then manifest="$retry/Cargo.toml"; fi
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
d=$root/reg/release/deps
flags=(-C opt-level=3 -C codegen-units=16 -C overflow-checks=yes --out-dir "$out" -L "dependency=$d")
rustc +1.95.0 --edition=2021 --crate-name backend --crate-type rlib -A dead_code "${flags[@]}" \
    --extern "chrono=$(one "$d" chrono)" --extern "rand=$(one "$d" rand)" \
    --extern "parking_lot=$(one "$d" parking_lot)" \
    --extern "tikv_jemallocator=$(one "$d" tikv_jemallocator)" "$retry/main.rs"

# Export the same private helper across the probe's crate boundary.
sed -n '/^fn remove_file_if_exists(/,/^}/p' src/node115-base/src/daily_liner.rs |
    sed 's/^fn /pub fn /' > "$out/remove.rs"
if [[ ${3:-} == unit ]]; then
    sed -i 's/anyhow::Result<bool>/anyhow::Result<()>/;s/Ok(present)/Ok(())/' "$out/remove.rs"
fi
if [[ ${3:-} == direct ]]; then
    sed -i '/let message =/,/return Err(anyhow::Error::msg/c\                anyhow::bail!("remove_file_if_exists {path}: {error}");' "$out/remove.rs"
fi
flags+=(--edition=2024 -L "dependency=$h" --extern "node115_base=$(one "$h" node115_base)"
        --extern "chrono=$(one "$h" chrono)" --extern "anyhow=$(one "$h" anyhow)")
{
    cat "$p/calendar.rs"
    printf '\n#[inline(never)]\n'
    cat "$out/remove.rs"
    cat <<'RS'

// Taking the address keeps the ordinary drop entry in this codegen context.
#[inline(never)]
pub fn error_drop() -> *const () {
    std::ptr::drop_in_place::<std::io::Error> as *const ()
}
RS
} > "$out/calendar.rs"
if [[ ${3:-} == direct || ${3:-} == unaddressed ]]; then
    sed -i '/^\/\/ Taking the address/,$d' "$out/calendar.rs"
fi
rustc +1.95.0 --crate-name calendar --crate-type rlib "${flags[@]}" "$out/calendar.rs"
source="$p/driver.rs"
if [[ ${3:-} == predicate ]]; then
    sed 's/map_or_else(|_| false, /is_ok_and(/' "$source" > "$out/driver.rs"
    source="$out/driver.rs"
elif [[ ${3:-} == direct || ${3:-} == local || ${3:-} == unaddressed ]]; then
    sed '/black_box(calendar::error_drop());/d' "$source" > "$out/driver.rs"
    source="$out/driver.rs"
fi
rustc +1.95.0 --crate-name daily "${flags[@]}" \
    --extern "backend=$out/libbackend.rlib" --extern "calendar=$out/libcalendar.rlib" \
    --remap-path-prefix="$source=base/src/daily_liner.rs" \
    -C save-temps -C lto=thin -C linker=true "$source"
