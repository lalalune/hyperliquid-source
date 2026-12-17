set -euo pipefail
b=artifacts/node/115/hl-node
mkdir -p work
python3 -V
readelf --version | head -1
readelf -wf "$b" | grep -E 'pc=0*(1d7f620|1f2bd40|1ed1180)\.' >work/l1-transfer.fde
readelf -rW "$b" | grep -E '^0*64df508 .*GLOB_DAT .*memcpy@GLIBC_2.14 '
python3 "$(dirname "$0")/trace.py" "$b"
