set -eu
for pair in '366aa68 366aa99' '366ac25 366ac40' '47159b0 4715a07' '3ece840 3ecec42'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node | sed -E 's/ <[^>]*>//g;s/[[:space:]]+$//'
done
