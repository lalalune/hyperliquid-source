set -eu
node=artifacts/node/115/hl-node
sha256sum "$node"
rustc +1.95.0 -Vv
python3 -V
objdump --version | head -1
for range in '0x5a6b6c0 0x5a6b7fe' '0x5a6ba2b 0x5a6ba3b' '0x5a44990 0x5a449dc' '0x5a41000 0x5a41135' '0x5a47120 0x5a471ad' '0x5a462f0 0x5a4637d' '0x5a52490 0x5a524ea'; do
    set -- $range
    objdump -wd -Mintel --start-address="$1" --stop-address="$2" "$node"
done
