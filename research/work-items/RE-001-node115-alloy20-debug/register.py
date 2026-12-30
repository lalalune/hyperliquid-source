"""Register the two methods in their respective existing dependency shards."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX, build_delta, sha, require
from register_census_delta import register

index = ROOT/"research/byte-windows.json"
shards = {"rust-core": "research/byte-windows/dep-rust-core-02.json",
          "vendored-crates": "research/byte-windows/dep-vendored-crates-06.json"}
data = (HERE/"census.json").read_bytes()
delta = build_delta(json.loads(data)["records"], sha((HERE/"bodies.bin").read_bytes()), sha(data))
require(sys.argv[1:] in ([], ["--register"]), "usage: register.py [--register]")
if sys.argv[1:]:
    register(HERE)
    reg = json.loads(index.read_bytes())
    require(reg["windows"][-len(delta["windows"]):] == delta["windows"], "delta")
    for row in delta["windows"]:
        path = ROOT/shards[row["dependency"]]
        owner = json.loads(path.read_bytes())
        owner["windows"].append(row)
        path.write_text(json.dumps(owner, separators=(",", ":"))+"\n", encoding="utf-8")
    del reg["windows"][-len(delta["windows"]):]
    index.write_text(json.dumps(reg, separators=(",", ":"))+"\n", encoding="utf-8")

reg = json.loads(index.read_bytes())
require(delta["evidence_sha256"].items() <= reg["evidence_sha256"].items(), "pins")
for row in delta["windows"]:
    path = shards[row["dependency"]]
    require(path in reg["shards"], "shard")
    items = json.loads((ROOT/path).read_bytes())["windows"]
    require([w for w in items if w["id"].startswith(WINDOW_PREFIX)] == [row], "row")
    print(hex(row["start"]), row["dependency"], row["end"]-row["start"])
