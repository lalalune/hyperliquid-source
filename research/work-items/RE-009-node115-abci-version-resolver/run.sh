set -euo pipefail
p=$(dirname "$0")
d=${RESOLVER_BUILD:-work/abci-version-resolver}
mkdir -p "$d"
d=$(realpath "$d")
rustc +1.95.0 -vV
python3 -c 'import capstone,elftools,sys; print(sys.version.split()[0],capstone.__version__,elftools.__version__)'
build_deps() {
    path=$1
    out=$2
    shift 2
    cargo +1.95.0 build --release --locked --offline -j1 \
      --manifest-path "research/work-items/$path/Cargo.toml" --target-dir "$d/$out" "$@"
}
build_deps RE-009-i3923-abci-lthash-entry-link b3 -p blake3
build_deps RE-009-node115-abci-state-writer-copies/probe common -p tikv-jemallocator -p anyhow
build_deps RE-008-i3916-indexed-node-metadata meta -p node_artifacts
python3 -u -B "$p/replay.py" "$d" "$@"
