set -eu
b=artifacts/node/115/hl-node
readelf -rW "$b" | grep -E '000000000(64df480|64df750|64df568|64e62c0) ' | sed 's/[[:space:]]*$//'
objdump -d -Mintel --start-address=0x3ee2c20 --stop-address=0x3ee33c1 "$b" | sed -E 's/ <[^>]*>//g;s/[[:space:]]+$//'
