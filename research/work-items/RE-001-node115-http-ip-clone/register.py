"""Register only this delta, then check the pinned vendored-crates shard and evidence."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX, build_delta, sha, require
from register_census_delta import register

index = ROOT / "research/byte-windows.json"
shard = ROOT / "research/byte-windows/dep-vendored-crates-06.json"
data = (HERE / "census.json").read_bytes()
delta = build_delta(json.loads(data)["records"], sha((HERE / "bodies.bin").read_bytes()), sha(data))
require(sys.argv[1:] in ([], ["--register"]), "usage: register.py [--register]")
if sys.argv[1:]:
    register(HERE)
    reg = json.loads(index.read_bytes())
    owner = json.loads(shard.read_bytes())
    n = len(delta["windows"])
    require(reg["windows"][-n:] == delta["windows"], "delta")
    owner["windows"].extend(reg["windows"][-n:])
    del reg["windows"][-n:]
    for path, payload in ((index, reg), (shard, owner)):
        path.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")

reg = json.loads(index.read_bytes())
require(shard.relative_to(ROOT).as_posix() in reg["shards"], "shard")
require(delta["evidence_sha256"].items() <= reg["evidence_sha256"].items(), "pins")
rows = [w for w in json.loads(shard.read_bytes())["windows"] if w["id"].startswith(WINDOW_PREFIX)]
require(sorted(rows, key=lambda w: w["start"]) == sorted(delta["windows"], key=lambda w: w["start"]), "rows")
print(len(rows), "vendored-crates windows", sum(w["end"]-w["start"] for w in rows), "bytes")
