set -euo pipefail
family=research/work-items/RE-012-node115-peer-response-queue
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT
for x in greeting-arbitration retry-delay reconnect-result pending-connect receive-cancel; do
    python3 -B "$family/$x/check.py" | sed 's/ *$//' >"$t/live"
    echo "$x"
    diff -U0 "$family/$x/offline.log" "$t/live" >"$t/diff" || test $? = 1
    tail -n+3 "$t/diff"
    sed -E '/^[^ ]+ [0-9a-f]{64}$/d' "$family/$x/offline.log" >"$t/old"
    sed -E '/^[^ ]+ [0-9a-f]{64}$/d' "$t/live" | diff "$t/old" -
done
