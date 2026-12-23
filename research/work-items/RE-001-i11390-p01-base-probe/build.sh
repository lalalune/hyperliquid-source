#!/usr/bin/env bash
# Build the p01 probe on top of the RE-009 base::fu workspace. Usage: build.sh OUT_DIR [control] (run from the repository root).
# With control, io_users is not called, so drop_in_place::<std::io::Error> has no other users.
set -euo pipefail
here=research/work-items/RE-001-i11390-p01-base-probe
ws=work/p01-base-probe/ws
rm -rf "$ws"; mkdir -p work/p01-base-probe
cp -R research/work-items/RE-009-node115-file-utils "$ws"
cp "$here/p01.rs" "$ws/base/src/p01.rs"
echo 'pub mod p01;' >> "$ws/base/src/lib.rs"
cp "$here/main.rs" "$ws/app/src/main.rs"
if [ "${2:-}" = control ]; then sed -i '/P01_IO/,+2d' "$ws/app/src/main.rs"; fi
rustc +1.95.0 -V
bash "$ws/build.sh" "$1" >/dev/null 2>&1
