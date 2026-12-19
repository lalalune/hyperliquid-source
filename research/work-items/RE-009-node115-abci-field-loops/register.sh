set -eu
d=research/work-items/RE-009-node115-abci-field-loops
# Run the existing overlap and delta checks on a temporary registry. Only the
# evidence pins belong in the real index. The new windows belong in fp-abci.
stage=$(mktemp -d work/loops-register.XXXXXX)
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
shard = Path("research/byte-windows/fp-abci.json")
reg = json.loads((stage/index).read_text())
new = reg["windows"][-4:]
del reg["windows"][-4:]
if ([w["start"] for w in new] != [0x2607240, 0x2a1ac50, 0x37146b0, 0x3715cd0]
        or any(w["component"] != "abci" or not w["id"].startswith("node115-abci-field-loops-") for w in new)
        or reg["windows"] != json.loads(index.read_text())["windows"] or str(shard) not in reg["shards"]):
    raise ValueError("unexpected delta")
rows = json.loads((stage/shard).read_text())
rows["windows"].extend(new)
for p, data in [(index, reg), (shard, rows)]:
    p.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n")
PY
