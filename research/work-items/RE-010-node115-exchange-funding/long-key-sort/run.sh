set -euo pipefail
p=$(dirname "$0")
h=research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc5_nearfix_rv2
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
sha256sum "$h"/Cargo.* "$h"/*/{Cargo.toml,src/*.rs} tools/bole_rate115.py
python3 -B "$p/compare.py" "$1"
