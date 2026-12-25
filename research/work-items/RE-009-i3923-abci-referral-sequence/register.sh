# Stage the repository's overlap-checked delta, then route one row to FeeTracker.
set -eu
d=research/work-items/RE-009-i3923-abci-referral-sequence
stage=$(mktemp -d work/referral-reg.XXXXXX)
mkdir -p "$stage/tools" "$stage/$d"
cp tools/{register_census_delta,byte_windows_io}.py "$stage/tools/"
cp "$d"/{census.py,census.json,bodies.bin} "$stage/$d/"
cp -r research/byte-windows{,.json} "$stage/research/"
python3 -c 'import json; print(*json.load(open("research/byte-windows.json"))["shards"],sep="\n")' | xargs -d "\n" cp --parents -t "$stage"
(cd "$stage" && python3 tools/register_census_delta.py "$d")
python3 - "$stage" <<'PY'
import json
from pathlib import Path
import sys

stage = Path(sys.argv[1])
index = Path("research/byte-windows.json")
shard = Path("research/byte-windows/fp-fees.json")
reg = json.loads((stage/index).read_text())
delta = reg["windows"][-1:]
assert [w["start"] for w in delta] == [0x413d530]
assert all(w["component"] == "fees" for w in delta)
reg["windows"] = reg["windows"][:-1]
assert reg["windows"] == json.loads(index.read_text())["windows"] and str(shard) in reg["shards"]
rows = json.loads((stage/shard).read_text())
rows["windows"].extend(delta)
for p, data in [(index, reg), (shard, rows)]:
    p.write_text(json.dumps(data, separators=(",", ":"), ensure_ascii=False) + "\n")
PY
