#!/usr/bin/env bash
# Build the RE-002-i3929-p01-hyper-fork-client harness (hyper 0.14.16 + node patch) with overlay/ on top: anyhow 1.0.86
# and a hyper::Error -> anyhow::Error conversion. The probe package uses codegen-units = 28.
# Usage: build.sh OUT_DIR (run from the repository root; needs hyper-0.14.16, hyper-tls-0.5.0 and anyhow-1.0.86 in the cargo registry).
set -euo pipefail
here=research/work-items/RE-002-i11390-p01-anyhow-hyper-error-drop
src=research/work-items/RE-002-i3929-p01-hyper-fork-client/harness
ws=work/p01-anyhow/harness
rm -rf "$ws"; mkdir -p work/p01-anyhow
cp -R "$src" "$ws"
sed -i '/cargo +1.95.0 fetch/d' "$ws/setup.sh"
bash "$ws/setup.sh"
cp -R "$here/overlay/." "$ws/"
rustc +1.95.0 -V
CARGO_INCREMENTAL=0 RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --locked --offline --manifest-path "$ws/Cargo.toml" --target-dir "$1" --config profile.release.package.hl_hf_probe.codegen-units=28 >/dev/null 2>&1
