"""Apply the packet delta with the repository registrar, routing each dependency to its shard."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX, build_delta, sha, require
from register_census_delta import register

index = ROOT / "research/byte-windows.json"
shards = {
    "vendored-crates": "research/byte-windows/dep-vendored-crates-06.json"}
data = (HERE / "census.json").read_bytes()
delta = build_delta(json.loads(data)["records"], sha((HERE / "bodies.bin").read_bytes()), sha(data))
rows = delta["windows"]
require(set(w["dependency"] for w in rows) == set(shards), "owners")
require(sys.argv[1:] in ([], ["--register"]), "usage: register.py [--register]")
if sys.argv[1:]:
    register(HERE)
    reg = json.loads(index.read_bytes())
    require(reg["windows"][-len(rows):] == rows, "delta")
    del reg["windows"][-len(rows):]
    for dep, name in shards.items():
        path = ROOT / name
        owner = json.loads(path.read_bytes())
        owner["windows"].extend(w for w in rows if w["dependency"] == dep)
        path.write_text(json.dumps(owner, separators=(",", ":")) + "\n", encoding="utf-8")
    index.write_text(json.dumps(reg, separators=(",", ":")) + "\n", encoding="utf-8")

reg = json.loads(index.read_bytes())
require(delta["evidence_sha256"].items() <= reg["evidence_sha256"].items(), "pins")
for dep, name in shards.items():
    require(name in reg["shards"], "shard")
    ws = json.loads((ROOT / name).read_bytes())["windows"]
    found = [w for w in ws if w["id"].startswith(WINDOW_PREFIX)]
    require(found == [w for w in rows if w["dependency"] == dep], "windows")
    print(dep, len(found), "windows", sum(w["end"]-w["start"] for w in found), "bytes")
