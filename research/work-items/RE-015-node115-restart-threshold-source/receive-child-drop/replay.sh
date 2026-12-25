set -euo pipefail
p=$(dirname "$0")
s=src/node115-restart-delay/comparison/receive.rs
n=artifacts/node/115/hl-node
w=work/i3927/child
mkdir -p "$w"
echo 'RE-012 #3927 #115'
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n"|sha256sum -c -
sha256sum "$n" "$s" "$p/cases.rs" "$p/check.py"
uname -sm
rustc -Vv
python3 -V
objdump --version|head -1
readelf -wf "$n"|grep -A1 '^004d2e84'
readelf -Wr "$n"|grep '^00000000064df4a0 '
for pair in '2ac0140 2ac01f5' '2aefee7 2aeff0e' '2af056a 2af0577'; do
  set -- $pair
  objdump -wd -Mintel --start-address=0x"$1" --stop-address=0x"$2" "$n"
done
rustc --edition 2024 --crate-type lib -O --emit obj "$s" -o "$w/drop.o"
objdump -wdr -Mintel -j .text.drop_receive "$w/drop.o"
objcopy -j .text.drop_receive -O binary "$w/drop.o" "$w/source.bin"
dd if="$n" bs=1 skip=$((0x2ac0140-4096)) count=181 status=none >"$w/target.bin"
wc -c "$w/"*.bin
sha256sum "$w/"*.bin
if cmp "$w/source.bin" "$w/target.bin"; then exit 1; fi
for level in 0 3; do
  rustc --edition 2024 -Copt-level="$level" "$p/cases.rs" -o "$w/cases$level"
done
python3 "$p/check.py" "$w/cases0" "$w/cases3"
