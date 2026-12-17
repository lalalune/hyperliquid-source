set -euo pipefail
q=$(dirname "$0")
bash "$q/../spot-encoded-membership/replay.sh"
n=artifacts/node/115/hl-node
readelf -wf "$n" | grep 'pc=0000000003c087b0'
for r in 3c087b0:3c08902 46aac75:46aacdb 46aae12:46aae2e; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
bash "$q/check.sh"
