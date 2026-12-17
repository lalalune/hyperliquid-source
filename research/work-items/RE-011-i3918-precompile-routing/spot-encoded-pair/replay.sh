set -euo pipefail
q=$(dirname "$0")
n=artifacts/node/115/hl-node
bash "$q/../spot-direct-map-miss/replay.sh"
readelf -wf "$n" | grep -E 'pc=0+(46aa570|46aac00)\.'
readelf -rW "$n" | grep -E '0(64e5b38|64e5a60) '
for r in 38e3767:38e378d 46aa570:46aa753 46aac00:46aac75 46aacf7:46aad01 46f12f1:46f1308; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
bash "$q/check.sh"
