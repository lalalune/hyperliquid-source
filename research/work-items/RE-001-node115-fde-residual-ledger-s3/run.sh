set -u
cd "$(git rev-parse --show-toplevel)"
P=research/work-items/RE-001-node115-fde-residual-ledger-s3
run() { echo "\$ $*"; "$@"; echo "exit=$?"; echo; }
run git log -1 --format="%H %s" 83a32ff517
run python3 -B $P/snapshot.py
run python3 -B research/work-items/RE-001-node115-fde-residual-ledger/ledger.py
run python3 -B $P/delta.py
run python3 -B -c "import json; d=json.load(open(\"$P/delta.json\"))[\"bracketed_residual_extents_inference\"]; [print(k, v[\"s2\"], v[\"s3\"]) for k, v in sorted(d.items(), key=lambda kv: -kv[1][\"s3\"])]"
run python3 -B -m pytest -q tests/test_fde_residual_ledger_s3_115.py
