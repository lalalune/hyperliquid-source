set -euo pipefail
p=$(dirname "$0")
d=${PAIR_BUILD:-work/abci-rmp-pairs}
mkdir -p "$d"
d=$(realpath "$d")
rustc +1.95.0 -vV
python3 -c 'import capstone,elftools,sys; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
RUSTFLAGS='-Coverflow-checks=yes -Csymbol-mangling-version=v0' cargo +1.95.0 build -j2 --locked --offline --release \
  --manifest-path research/work-items/RE-001-node115-state-json-readers/harness/Cargo.toml -p rmp -p rmp-serde -p serde_json -p serde --target-dir "$d/lib"
RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build -j2 --locked --offline --release \
  --manifest-path research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness/Cargo.toml -p tikv-jemallocator --target-dir "${PAIR_JEM:-$d/jem}"
python3 -B "$p/replay.py" "$d/lib/release/deps" "$(realpath "${PAIR_JEM:-$d/jem}")/release/deps" "$@"
