set -euo pipefail
q=$(dirname "$0")
bash "$q/../spot-stored-identity/replay.sh"
bash "$q/../spot-complement/replay.sh"
n=artifacts/node/115/hl-node
for r in 3c11730:3c11765 3c4ab00:3c4ab62 469f430:469f4e3; do
    objdump -d -Mintel --start-address=0x${r%:*} --stop-address=0x${r#*:} "$n" |
        sed -nE '/^ +[0-9a-f]+:/s/( <.*)?[[:space:]]*$//p'
done
sha256sum "$q/../spot-paired-price/vectors.py"
bash "$q/check.sh"
