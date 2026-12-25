#!/usr/bin/env bash
# Build only the two published independent layout models. No target needed.
set -euo pipefail
test "$(uname -sm)" = "Linux x86_64"
export RUSTUP_TOOLCHAIN=1.95.0 RUSTUP_AUTO_INSTALL=0 CARGO_NET_OFFLINE=true
export RAYON_NUM_THREADS=1 RUST_TEST_THREADS=1 PYTHONDONTWRITEBYTECODE=1
p=research/work-items/RE-009-i3910-raycreate42
rustc +1.95.0 -Vv
python3 -B -c 'import elftools;print("pyelftools",elftools.__version__)'
out=$1
mkdir "$out"
for k in shapes enums; do
    d=research/work-items/RE-002-node115-elf-root-$k
    sha256sum "$d"/{root.rs,"$k".rs,build.sh,replay.py}
    bash "$d/build.sh" "$out/$k"
    "$out/$k/$k-test"
done
python3 -B "$p/capture.py" "$out" "$out/compiler.json"
sha256sum "$out/compiler.json" | cut -d' ' -f1
