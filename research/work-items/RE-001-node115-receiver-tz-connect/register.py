"""Use the repository registrar and move just this delta to its dependency shards."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX, build_delta, sha, require
from register_census_delta import register

index = ROOT/"research/byte-windows.json"
data = (HERE/"census.json").read_bytes()
delta = build_delta(json.loads(data)["records"], sha((HERE/"bodies.bin").read_bytes()), sha(data))
require(sys.argv[1:] in ([], ["--register"]), "usage: register.py [--register]")
if sys.argv[1:]:
    register(HERE)
reg = json.loads(index.read_bytes())
require(delta["evidence_sha256"].items() <= reg["evidence_sha256"].items(), "pins")
if sys.argv[1:]:
    n = len(delta["windows"])
    require(reg["windows"][-n:] == delta["windows"], "delta")
    del reg["windows"][-n:]
    index.write_text(json.dumps(reg, separators=(",", ":")) + "\n", encoding="utf-8")
for dep, suffix in (("rust-std", ""), ("rust-core", "-02")):
    shard = ROOT/f"research/byte-windows/dep-{dep}{suffix}.json"
    require(shard.relative_to(ROOT).as_posix() in reg["shards"], "shard")
    owner = json.loads(shard.read_bytes())
    want = [w for w in delta["windows"] if w["dependency"] == dep]
    if sys.argv[1:]:
        owner["windows"].extend(want)
        shard.write_text(json.dumps(owner, separators=(",", ":")) + "\n", encoding="utf-8")
    rows = [w for w in owner["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(sorted(rows, key=lambda w: w["start"]) == want, "rows")
    print(dep, len(rows), "windows", sum(w["end"]-w["start"] for w in rows), "bytes")
