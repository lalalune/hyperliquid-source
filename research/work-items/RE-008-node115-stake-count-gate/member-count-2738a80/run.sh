set -eo pipefail
p=$(dirname "$0")
b=artifacts/node/115/hl-node
rustc -Vv
python3 -c 'import sys, elftools; print(sys.version, elftools.__version__)'
objdump --version | head -1
python3 "$p/replay.py"
readelf -rW "$b" | grep -E '^00000000064(df520|dfb50|3b488) '
objdump -d -Mintel --start-address=0x28aa2a8 --stop-address=0x28aa2b6 "$b"
objdump -d -Mintel --start-address=0x2738a80 --stop-address=0x2738c7f "$b"
for mode in '' --release; do
    cargo test --offline --locked --manifest-path src/node115-stake-count-gate/Cargo.toml $mode
done
