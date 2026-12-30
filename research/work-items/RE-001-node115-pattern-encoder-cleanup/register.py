"""Route the checked census delta to its two dependency shards."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX, build_delta, sha, require
from register_census_delta import register

index = ROOT / "research/byte-windows.json"
data = (HERE / "census.json").read_bytes()
delta = build_delta(json.loads(data)["records"], sha((HERE / "bodies.bin").read_bytes()), sha(data))
require(sys.argv[1:] in ([], ["--register"]), "usage: register.py [--register]")
if sys.argv[1:]:
    register(HERE)
    reg = json.loads(index.read_bytes())
    require(reg["windows"][-2:] == delta["windows"], "delta")
    del reg["windows"][-2:]
    for w in delta["windows"]:
        path = ROOT / ("research/byte-windows/dep-"+w["dependency"]+"-01.json")
        owner = json.loads(path.read_bytes())
        owner["windows"].append(w)
        path.write_text(json.dumps(owner, separators=(",", ":"))+"\n", encoding="utf-8")
    index.write_text(json.dumps(reg, separators=(",", ":"))+"\n", encoding="utf-8")

reg = json.loads(index.read_bytes())
require(delta["evidence_sha256"].items() <= reg["evidence_sha256"].items(), "pins")
for w in delta["windows"]:
    shard = "research/byte-windows/dep-"+w["dependency"]+"-01.json"
    require(shard in reg["shards"], "shard")
    rows = [r for r in json.loads((ROOT/shard).read_bytes())["windows"] if r["id"].startswith(WINDOW_PREFIX)]
    require(rows == [w], "row")
    print(w["dependency"], hex(w["start"]), w["end"]-w["start"], "bytes")
