#!/usr/bin/env bash
# From the repository root after make fde-index. Never execute the ELF.
set -euo pipefail
export LC_ALL=C
elf=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $elf" | sha256sum -c -
sha256sum "$elf"
objdump --version | head -1

# Decode from each unwind start and keep selected instruction rows with bytes.
rows() {
    local end
    end=$(awk -v start="0x$1" '$1 == start {print $2}' work/index/node-115-fde.tsv)
    echo "0x$1..$end"
    objdump -dw -Mintel --start-address="0x$1" --stop-address="$end" "$elf" |
        grep -E "^ ($2):" | sed 's/ <.*//;s/[[:space:]]*$//'
}
# Vote writer, target store, 20 + 12 byte rows.
rows 3c3c260 '3c3c(2dd|2e2|2ea|2ef|3a2|70e|715|746|74e|75e|761|767)'
rows 368fa30 '368(fa46|fa4e|fa56|fac6|facb|ffb5|ffd7|ffe2|ffec)|36900(45|48|52|57|97|9a|a2|aa)'
rows 3ce3660 '3ce3(66e|731|738|748|74b|74e|752|772|775|77a|77e|78b)'
# Outer iterator and removal loop.
rows 3c35fe0 '3c3(5ff[147]|60dc|60e4|60ec|60f4|60f9|6101|6109|6125|612c|6141|6170|6179|6185|619a|619f|61a5|61f5|6429)'
rows 3d6e9d0 '3d6(e9e9|e9ed|ea4e|ea56|ea73|ea7d|ea87|ea92|eaa3|eaa8|eaad|eae1|eaec|eb14|eb1f|ebba|ebb6|ec0d|ec16|ec35|ec55|ec82|ecb8|eceb|ecf0|ecfa|ed02|ed05|ed0a|ed0c|ed12|ed33|ed72)'
# First candidate and remaining candidates.
rows 4230410 '4230(420|424|427|440|4bf|527|581|5cd|636|63a|68e|692|697|69a|69f|6a1|6a3|6a5|6b0|6b5|6b7|6bc|6c0|6c5|6c7|6c9|6d0|6d8|6da)'
rows 3c6d3d0 '3c6d(43d|444|44b)'
rows 3c6d260 '3c6d(2ce|2d2|2d6|2da)'
rows 3d3bb60 '3d3bb(77|7c|7e|80|82|8e|92|94|96|9c|a0|a5)'
# Signed date, unsigned seconds and fraction in ring and tree paths.
rows 37c2600 '37c2(630|633|635|640|64d|650|654|658|65a|67b|69.|6a.|6c0|6c2|713|718|71b|71e|72.|73.|740|742|748|74a)'
rows 37c0a80 '37c0(a8e|a90|a94|ac3|aca|adb|add|b1f|b2.|b3.|b50|ba3|bab|bb.|bc.|bd5)'
# Whole-key removal including length stores.
rows 3689390 '36893(ac|b5|bf|c4)'
rows 3ce5ff0 '3ce6(001|004|0a0|0a5|0a8|0c7|0f8|120|125|134|165|18d|191|301|306|309)'
rows 3712f80 '3712f(9f|cf|d3)'
