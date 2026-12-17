set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")
d=src/node115-digest-reference-handoff
for f in split-demotion demotion-stop iterator-first iterator-ascent; do
    python3 -B "$p/../RE-017-node115-tracker-$f/verify.py" > /dev/null
    echo "$f passed"
done
python3 -B "$p/split-graph/verify.py" | diff -u "$p/split-graph/graph.json" -
python3 -B "$p/history-partition/verify.py" | python3 -c '
import json,sys,hashlib,pathlib
new=json.load(sys.stdin)
old=json.load(open(sys.argv[1]))
path="src/node115-digest-reference-handoff/timer.rs"
old["records"][1]["sources"][path]=hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()
assert old==new
print("historical comparison unchanged except live timer digest")' "$p/history-partition/results.json"
cargo test --manifest-path "$d/Cargo.toml" --locked --offline --test demotion -- --nocapture
bash "$p/recheck-replay/check.sh"
