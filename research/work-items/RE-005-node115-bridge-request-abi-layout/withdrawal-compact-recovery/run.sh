set -eu
p=$(dirname "$0")
s=src/node115-bridge-request-abi
echo "bash $0"
rustc -Vv
cargo -V
readelf --version | head -1
python3 -c 'import sys, capstone; print(sys.version, capstone.__version__)'
sha256sum "$s"/Cargo.lock "$s"/src/*.rs "$s"/tests/*.rs
sha256sum tools/staking_snapshot_members115.py tools/elf_index.py tools/fde_extents.py
sha256sum src/node115-nested-certificate-decision/src/keccak.rs tools/evm_keccak_ripemd_115.py research/work-items/RE-005-node115-domain-separator/domains.tsv
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
for mode in '' --release; do
    cargo test --offline --locked --manifest-path "$s/Cargo.toml" $mode
done
rustfmt --edition 2021 --check "$p/probe.rs"
t=$(mktemp -d work/compact-bridge.XXXXXX)
trap 'rm -rf "$t"' EXIT
for level in 0 3; do
    rustc --edition=2021 --crate-name node115_bridge_request_abi --crate-type rlib -Copt-level="$level" "$s/src/lib.rs" -o "$t/libabi.rlib"
    rustc --edition=2021 -Copt-level="$level" --extern node115_bridge_request_abi="$t/libabi.rlib" "$p/probe.rs" -o "$t/probe$level"
done
python3 -Bu "$p/replay.py" "$t"
