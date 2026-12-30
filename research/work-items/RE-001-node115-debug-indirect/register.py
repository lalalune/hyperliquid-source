"""Use register_census_delta and route only its new windows by dependency."""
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
if sys.argv[1:]:
    n = len(delta["windows"])
    require(reg["windows"][-n:] == delta["windows"], "delta")
    del reg["windows"][-n:]
require(delta["evidence_sha256"].items() <= reg["evidence_sha256"].items(), "pins")
for dep in ("rust-alloc", "rust-core"):
    path = ROOT / f"research/byte-windows/dep-{dep}-01.json"
    require(path.relative_to(ROOT).as_posix() in reg["shards"], "dependency shard")
    shard = json.loads(path.read_bytes())
    rows = [w for w in delta["windows"] if w["dependency"] == dep]
    if sys.argv[1:]:
        shard["windows"].extend(rows)
        path.write_text(json.dumps(shard, separators=(",", ":")) + "\n", encoding="utf-8")
    actual = [w for w in shard["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    require(len(rows) == 2 and sorted(actual, key=lambda w: w["start"]) == rows, "registration")
    print(dep, len(rows), "windows")
if sys.argv[1:]:
    index.write_text(json.dumps(reg, separators=(",", ":")) + "\n", encoding="utf-8")
