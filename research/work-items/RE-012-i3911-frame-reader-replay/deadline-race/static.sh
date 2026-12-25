set -eu
node=artifacts/node/115/hl-node
sha256sum "$node"
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
for pair in '0x5ab4390 0x5ab5b4d' '0x2b788e0 0x2b79e2e' '0x2b698f0 0x2b69ae1'; do
    set -- $pair
    objdump -wd -Mintel --start-address="$1" --stop-address="$2" "$node" |
        grep -B4 -A6 -E '64e1358 |5ab43f5:|2b78945:|2b698f0 |5ab3a50 '
done
