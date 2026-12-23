set -eu
b=artifacts/node/115/hl-node
readelf -rW "$b" | grep -E '000000000(64df588|64df498) ' | sed 's/[[:space:]]*$//'
for range in '43bd880 43bd90a' '43bd700 43bd780' '43bd550 43bd639'; do
    set -- $range
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 "$b" | sed -E 's/ <[^>]*>//g;s/[[:space:]]+$//'
done
