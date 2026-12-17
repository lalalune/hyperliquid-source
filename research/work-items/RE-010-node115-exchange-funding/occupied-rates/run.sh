set -euo pipefail
p=$(dirname "$0")
w=work/i3919/occupied
t=artifacts/node/115/hl-node
mkdir -p "$w"
sha256sum "$p/../root-growth/growth.py"
rustc -V
python3 -V
readelf --version | head -1
sha256sum "$t" "$p/replace.rs" src/node115-base/src/l1_map.rs tools/{bole_rate115,x86_115}.py
readelf -wf "$t" | grep -E 'pc=000000000(2bdf8f0|2dc13a0|24c7360|23b9ba0|236bbf0|1cf11a0|26deb80|1c8e630|4f39d60|4fa4e60|4205370)\.\.' > "$w/fde"
cat "$w/fde"
readelf -Wr "$t" | grep -E '^000000000(64df480|64df4a0|64df508|64df568|64e59b8) '
for pair in 2bdfca0:2bdfcc0 2dc168c:2dc171b 2dc1779:2dc178b 420555a:42055a5; do
    objdump -Mintel -d --start-address=0x${pair%:*} --stop-address=0x${pair#*:} "$t" | sed -n '/^ /p' | sed 's/ *<.*//;s/[[:space:]]*$//'
done
for opt in 0 3; do
    rustc --edition 2024 -Copt-level=$opt -Coverflow-checks=yes "$p/replace.rs" -o "$w/growth"
    "$w/growth" > "$w/out$opt"
done
cmp "$w/out0" "$w/out3"
python3 -B "$p/replace.py"
