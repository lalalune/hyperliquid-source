set -eu
node=artifacts/node/115/hl-node
sha256sum "$node"
rustc +1.95.0 -Vv
python3 -V
objdump --version |head -1
for pair in '0x5ab553f 0x5ab5710' '0x2b79838 0x2b79a0c'; do
    set -- $pair
    objdump -wd -Mintel --start-address="$1" --stop-address="$2" "$node"
done
for va in 0x43460d 0x44e70c; do
    objdump -s --start-address="$va" --stop-address=$((va+32)) "$node"
done
