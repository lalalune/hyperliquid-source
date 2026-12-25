#!/usr/bin/env bash
# Eight Rust analysis links. Never invoke the generated libraries.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "${2:-$here/../../..}" && pwd)
mkdir -p "${1:?fresh output directory}"
out=$(cd "$1" && pwd)
cd "$out"
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true RAYON_NUM_THREADS=1
unset SOURCE LIMIT
rustc -vV
cargo -V
python3 -c 'import capstone, elftools; print("Capstone",capstone.__version__, "pyelftools", elftools.__version__)'
bash "$here/probes.sh" "$root/research/work-items/RE-009-i3910-arguments-proof"
bash "$here/active.sh" "$root" "$out/active"
