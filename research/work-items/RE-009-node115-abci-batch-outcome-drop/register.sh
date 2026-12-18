set -eu
d=research/work-items/RE-009-node115-abci-batch-outcome-drop
# Run the existing overlap and delta checks on a temporary registry. Only the
# evidence pins belong in the real index. The new window belongs in dep-rust-core-enum-drops.
stage=$(mktemp -d work/outcome-register.XXXXXX)
mkdir -p "$stage/tools" "$stage/$d"
cp tools/register_census_delta.py "$stage/tools/"
cp "$d"/{census.py,census.json,bodies.bin} "$stage/$d/"
cp -r research/byte-windows{,.json} "$stage/research/"
(cd "$stage" && python3 -B tools/register_census_delta.py "$d")
python3 - "$stage" <<'PY'
import json
from pathlib import Path
import sys

stage = Path(sys.argv[1])
index = Path("research/byte-windows.json")
shard = Path("research/byte-windows/dep-rust-core-enum-drops.json")
reg = json.loads((stage/index).read_text())
w = reg["windows"].pop()
if (w["id"] != "node115-abci-batch-outcome-drop-2781f30" or w["component"] != "abci"
        or reg["windows"] != json.loads(index.read_text())["windows"] or str(shard) not in reg["shards"]):
    raise ValueError("unexpected delta")
rows = json.loads((stage/shard).read_text())
rows["windows"].append(w)
for p, data in [(index, reg), (shard, rows)]:
    p.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n")
PY
