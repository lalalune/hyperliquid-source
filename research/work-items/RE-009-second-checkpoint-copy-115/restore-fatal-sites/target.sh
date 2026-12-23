set -eu
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" |sha256sum -c -
objdump --version |head -1
readelf -rW "$elf" |grep -E '^0+(64e0940|64df6a0|648b868|64e0928) '
for span in 446827f:44682ef 446897c:44689b5 446851e:4468554 4468782:44687c2; do
    objdump -d -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$elf" |sed -E 's/ <[^>]*>//g;s/[[:space:]]+$//'
done
