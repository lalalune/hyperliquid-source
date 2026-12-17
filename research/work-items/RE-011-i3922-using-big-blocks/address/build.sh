#!/bin/bash
# Same locked harness as the JsonStorageKey comparison, with a different inlining context.
set -euo pipefail
base=research/work-items/RE-011-i3922-using-big-blocks
out=$1
mkdir -p "$out/input"
cp "$base"/{readers.rs,key.rs,additional.rs} "$out/input/"
sed -i '/pub fn read(raw:/a\                std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));' "$out/input/readers.rs"
sed '/^RUSTFLAGS=/i echo "[profile.release.package.deps_alloy_serde]" >> "$src/$alloy/Cargo.toml"\necho "codegen-units = 5" >> "$src/$alloy/Cargo.toml"' "$base/build.sh" > "$out/input/build.sh"
bash "$out/input/build.sh" "$out" key
