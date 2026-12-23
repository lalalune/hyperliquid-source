set -eu
node=artifacts/node/115/hl-node
sha256sum "$node"
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
for pair in '0x5ab56b8 0x5ab5954' '0x2b799ba 0x2b79c41'; do
    set -- $pair
    objdump -wd -Mintel --start-address="$1" --stop-address="$2" "$node"
done
