set -eu
dir=$(cd "${1:?target directory}" 2>/dev/null && pwd || (mkdir -p "$1" && cd "$1" && pwd))
cd "$(dirname "$0")"
CARGO_TARGET_DIR="$dir" RUSTFLAGS="-Csave-temps --cfg node115_observer_layout" \
  cargo +1.95.0 rustc --offline --locked --release --bin ip-semaphore-constructor -- \
  --remap-path-prefix=src/../../../../src/net-utils=net_utils
