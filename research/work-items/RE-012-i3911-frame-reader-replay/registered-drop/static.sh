set -eu
node=artifacts/node/115/hl-node
sha256sum "$node"
python3 -V
objdump --version | head -1
for range in '0x5a47120 0x5a47183' '0x5a462f0 0x5a46353' '0x5a52490 0x5a52518' '0x5ceafd0 0x5ceb1a4'; do
    set -- $range
    objdump -wd -Mintel --start-address="$1" --stop-address="$2" "$node"
done
