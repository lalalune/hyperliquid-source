set -eu
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
objdump --version | head -1
readelf -rW "$elf" |grep -E '^0+64e0(928|930|950|a18) '
for span in 4468482:44684e2 15028f0:15029da 1500a60:1500b83 1500d20:1500e43; do
    objdump -d -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$elf" |sed -E 's/ <[^>]*>//g;s/[[:space:]]+$//'
done
