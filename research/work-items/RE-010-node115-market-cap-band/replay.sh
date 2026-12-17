x23!/bin/bash
set -euo pipefail
d=$(dirname "$0")
echo "RE-010 #3914 Linux x86-64 #115 bash $d/replay.sh"
rustc +1.95.0 -vV | grep -E "^(rustc|LLVM)"
llc-22 --version | grep -i "llvm version"
objdump -Mintel -d --no-show-raw-insn --start-address=0x38bcaa0 --stop-address=0x38bcb74 artifacts/node/115/hl-node | grep -E "^ +[0-9a-f]+:" | cut -d"<" -f1 | sed "s/ *$//"
readelf -rW artifacts/node/115/hl-node | grep -E "^0*(64f01c0|63fe268|63fe270|63fe278|64df9f0) "
python3 -B "$d/compare.py" artifacts/node/115/hl-node work/re010-market-cap-band
