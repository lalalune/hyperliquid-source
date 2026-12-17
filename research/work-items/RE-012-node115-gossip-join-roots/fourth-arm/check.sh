#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
p=$(dirname "$0")
b=artifacts/node/115/hl-node
echo "RE-012 #3927 Linux x86-64 #115 | bash $p/check.sh"
sha256sum "$b"
python3 --version
for tool in objdump llvm-objdump readelf; do "$tool" --version | sed -n '1p'; done
python3 -O "$p/trace.py" | diff - "$p/trace.log"
tail -12 "$p/trace.log"
readelf -Wr "$b" | grep -E '^0+(64479d0|64479e0|64e0950|64e73a0|64e74d0) '
# Independently decode from unwind starts and check LLVM branch destinations.
for row in '2adce40 2add17a' '2b41b70 2b421f4' '25d3f20 25d4aaa'; do
    read -r lo hi <<<"$row"
    llvm-objdump -d --x86-asm-syntax=intel --start-address="0x$lo" --stop-address="0x$hi" "$b"
done | awk '
BEGIN {
    want["2adcedc:"]="je 0x2add148"
    want["2adcef9:"]="je 0x2add0e5"
    want["2adcf07:"]="jmp 0x2add148"
    want["2add11d:"]="jne 0x2add8e6"
    want["2add175:"]="jmp 0x2add8cc"
    want["25d49d3:"]="je 0x25d49a0"
    want["25d49ad:"]="jne 0x25d4a8d"
    want["2b421ef:"]="jmp 0x2b422a8"
}
$1 in want {
    print
    if ($(NF-2) " " $(NF-1) != want[$1]) exit 1
    delete want[$1]
}
END {if (length(want)) exit 1}
'
echo "LLVM 8/8 edges passed"
