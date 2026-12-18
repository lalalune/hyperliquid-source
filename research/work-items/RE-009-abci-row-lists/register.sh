# Stage the repository's overlap-checked delta, then route only its nine rows to ABCI.
set -eu
d=research/work-items/RE-009-abci-row-lists
stage=$(mktemp -d work/rows-reg.XXXXXX)
mkdir -p "$stage/tools" "$stage/$d"
cp tools/register_census_delta.py "$stage/tools/"
cp "$d"/{census.py,census.json,bodies.bin} "$stage/$d/"
cp -r research/byte-windows{,.json} "$stage/research/"
(cd "$stage" && python3 tools/register_census_delta.py "$d")
python3 - "$stage" <<'PY'
import json
from pathlib import Path
import sys

stage = Path(sys.argv[1])
index = Path("research/byte-windows.json")
shard = Path("research/byte-windows/fp-abci.json")
reg = json.loads((stage/index).read_text())
delta = reg["windows"][-9:]
assert [w["start"] for w in delta] == [0x5b32e20, 0x5b32f80, 0x5b330e0, 0x562b200, 0x567a320, 0x5b0da90, 0x5b0fdd0, 0x5b131a0, 0x5b6d160]
assert all(w["component"] == "abci" for w in delta)
reg["windows"] = reg["windows"][:-9]
assert reg["windows"] == json.loads(index.read_text())["windows"] and str(shard) in reg["shards"]
rows = json.loads((stage/shard).read_text())
rows["windows"].extend(delta)
for p, data in [(index, reg), (shard, rows)]:
    p.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n")
PY
