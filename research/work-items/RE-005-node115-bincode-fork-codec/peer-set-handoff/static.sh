set -eu
b=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $b" |sha256sum -c -
readelf -SW "$b"|grep ' .text '
readelf -wf "$b"|grep -E ' FDE .*pc=0+(53ef680|26ca410|4de6210|2dd2980|515d170|580bbf0|4f3a610|4f3ac90|5aac7c0)'
readelf -rW "$b"|grep -E '^0+64e(8678|52d8) '
for pair in 5aac901:5aac906 4de6210:4de6467 2dd2980:2dd2bd7 53ef680:53ef73c 26ca410:26ca4cc 515d170:515d2ed 580bbf0:580bd5a; do
 objdump -wd -Mintel --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$b"
done
