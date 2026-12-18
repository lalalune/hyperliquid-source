# Stage the repository's overlap-checked delta, then route one row to Exchange.
set -eu
d=research/work-items/RE-009-abci-begin-keys
stage=$(mktemp -d work/begin-keys-reg.XXXXXX)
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
shard = Path("research/byte-windows/fp-exchange.json")
reg = json.loads((stage/index).read_text())
delta = reg["windows"][-1:]
assert [w["start"] for w in delta] == [0x5b86500]
assert all(w["component"] == "exchange" for w in delta)
reg["windows"] = reg["windows"][:-1]
assert reg["windows"] == json.loads(index.read_text())["windows"] and str(shard) in reg["shards"]
rows = json.loads((stage/shard).read_text())
rows["windows"].extend(delta)
for p, data in [(index, reg), (shard, rows)]:
    p.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n")
PY
