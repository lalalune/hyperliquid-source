set -euo pipefail
q=$(dirname "$0")
p=$(dirname "$q")
c=src/node115-digest-reference-handoff
git rev-parse HEAD
sha256sum artifacts/node/115/hl-node "$c/timer.rs" "$c/tests/single_history.rs"
rustc -V
python3 -V
readelf --version | head -1
python3 -B "$p/single-result/verify.py" | grep -E '5afacce|5376580|5afaca4|5afacab|5afad05|mutation rejected'
python3 -B "$p/history-demotion/verify.py" | diff -u "$p/history-demotion/anchors.json" -
echo 'both demotion paths reproduced'
cargo test --manifest-path "$c/Cargo.toml" --locked --offline --test single_history -- --nocapture
bash "$p/history-demotion/check.sh"
python3 -B "$p/history-rank/verify.py" | python3 -c '
import json,sys
new=json.load(sys.stdin)
old=json.load(open(sys.argv[1]))
for x,y in zip(new["records"],old["records"], strict=True):
    for k in ("start","end","raw_equal","rejected","emitted","target_body_sha256"):
        assert x[k]==y[k]
    print(x["start"],x["emitted"],len(x["differing_offsets"]),x["compiler_sha256"],x["rejected"])
' "$p/history-rank/results.json"
