#!/usr/bin/env bash
# Independent binutils check of caller spills, list dispatch and method slots.
set -euo pipefail
n=artifacts/node/115/hl-node
echo "RE-001 #3913 bash research/work-items/RE-001-node115-fees-discount-debug/parent-adapter/test.sh"
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c -
sha256sum "$n"
readelf --version | head -1
objdump --version | head -1
disassemble() {
    objdump -dw -Mintel --start-address="$1" --stop-address="$2" "$n"
}
parent=$(disassemble 0x36ccc20 0x36cce6e)
for pair in '36ccc95.*# 646a1c0' '36cccba.*# 646a1e0' '36ccce6.*# 6468e00'; do
    grep -E "$pair " <<<"$parent"
done
for offset in 50 60 70 90; do
    grep -F "[rsp+0x$offset],rax" <<<"$parent"
done
grep -E '36ccc(90|a1|ab|b5|c1|c9|d9|de|ed):' <<<"$parent"
loop=$(disassemble 0x3d81880 0x3d8194d)
grep -E '3d818cf:.*# 6482140 ' <<<"$loop"
grep -E '3d818(f0|f5|fc|ff):|3d81902:' <<<"$loop"
relocs=$(readelf -Wr "$n")
for pair in '646a1d8 1688450' '646a1f8 3713980' '6468e18 46dc810' '6482158 46dc810'; do
    grep -E "^0+${pair% *} .*R_X86_64_RELATIVE +${pair#* }$" <<<"$relocs"
done
echo "parent and list dispatch checks passed"
