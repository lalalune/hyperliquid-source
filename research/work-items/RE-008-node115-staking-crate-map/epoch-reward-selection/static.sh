# Run from repository root after make fde-index.
set -euo pipefail
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
objdump --version | sed -n '1p'
readelf -SW "$elf" | grep ' .text '
readelf -rW "$elf" | grep -E '^00000000064e(4f40|8d08) '
# Disassemble from the unwind start, retaining selected ELF VA rows.
rows() {
    local end
    end=$(awk -v va="0x$1" '$1==va {print $2}' work/index/node-115-fde.tsv)
    echo "FDE 0x$1..$end"
    objdump -dw -Mintel --start-address="0x$1" --stop-address="$end" "$elf" |
        grep -E "^ +($2):" | sed -E 's/ <.*//;s/[[:space:]]+$//'
}
rows 5483850 '5483867|54838f[15]'
rows 5483f50 '5483f67|5483ff[15]'
rows 54897e0 '54897fb|548994[19c]'
rows 5486720 '548673b|548688[19c]'
rows 3c3f780 '3c3f(796|7ab|7af|87d|892|899|8a5|8ac|8af|8b1|8b8|8e5|8fb|928|930|938|a39|ad4|c5f|c63|c66|c71|c75|c78|c7a|c7d|c80|c85|c89|c90)'
rows 422c320 '422c(33e|342|348|360|36e|371|376|37a|380|389|38e|396|39b|39e|3a0|3a3|3a6|3af|3ba|3bd|3c0|3c6|406|791|7da|7e2|7ea|7f7|7fc)'
rows 3c38360 '3c38(36f|372|376|37d|382|385|390|394|39a|3ca|460)'
rows 3be6f50 '3be6f(5[7be]|6[57a]|7[18c]|8[36ad]|b5)|3be7(09d|0a1|13d|141|1bd|1c1)'
rows 35c1a40 '35c1(ab3|b6f)'
rows 434f110 '434f(182|189|18c|1c9|1d0|1d3|1f3|25a|25e|261|276|288)'
rows 4224b30 '4224(b4b|bb6|c9b|d17|d1c|d23|d25|d7a)'
rows 3bcb810 3bcb874
rows 3dce3c0 '3dce(3df|5b4)'
rows 3d66500 '3d66(54b|552|56b|57d|5b0|6ca|6d8|789|78e|793|796|8b1|8b5|8db|8fc)'
