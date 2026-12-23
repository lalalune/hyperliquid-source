set -euo pipefail
p=$(dirname "$0")
d=${DROP_BUILD:-work/abci-owned-iterator-drop}
mkdir -p "$d"
d=$(realpath "$d")
rustc +1.95.0 -vV
python3 -c 'import capstone,elftools,sys; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build -j2 --locked --offline --release \
  --manifest-path research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness/Cargo.toml -p tikv-jemallocator --target-dir "$d"
python3 -B "$p/replay.py" "$d/release/deps" "$@"
