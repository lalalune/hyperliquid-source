set -eu
for pair in '366af60 366b035' '366b040 366b0c6' '3ed25b0 3ed26d2'; do
    set -- $pair
    objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node | sed -E 's/ <[^>]*>//g;s/[[:space:]]+$//'
done
