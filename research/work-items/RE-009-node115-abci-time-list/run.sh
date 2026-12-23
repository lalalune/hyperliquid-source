set -euo pipefail
p=$(dirname "$0")
deps=${PAIR_BUILD:-"$PWD/work/abci-time-list"}
mkdir -p "$deps"
deps=$(realpath "$deps")
rustc +1.95.0 -vV
python3 -c 'import capstone,elftools,sys; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
(cd research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness &&
 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --locked --offline --release -j3 -p blake3 -p tikv-jemallocator --target-dir "$deps")
python3 -B "$p/check.py" "$deps/release/deps" "$@"
