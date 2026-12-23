set -eu
node=artifacts/node/115/hl-node
sha256sum "$node"
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
for extent in '0x5ab4390 0x5ab5b4d' '0x2b788e0 0x2b79e2e' '0x5ab3a50 0x5ab3b81' '0x2b780d0 0x2b782d5' '0x2b698f0 0x2b69ae1'; do
    set -- $extent
    objdump -wd -Mintel --start-address="$1" --stop-address="$2" "$node" |
        grep -B5 -A4 -E '5cdfa50 |64e0750 |64e1358 |64df4a0 |5ab3a50 |2b780d0 |2b698f0 |4ece740 |2a026d0 '
done
