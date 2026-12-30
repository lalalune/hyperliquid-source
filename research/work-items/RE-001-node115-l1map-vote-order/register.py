"""Route the comparison through the census registrar to the foundation shard."""
import json
import sys

from census import HERE, ROOT, WINDOW_PREFIX, build_delta, c
from register_census_delta import register

index = ROOT / "research/byte-windows.json"
shard = ROOT / "research/byte-windows/fp-foundation.json"
data = (HERE / "census.json").read_bytes()
delta = build_delta(json.loads(data)["records"], c.digest((HERE / "bodies.bin").read_bytes()), c.digest(data))
windows = delta["windows"]
c.require(all(w["component"] == "foundation" and "dependency" not in w for w in windows)
          and [w["start"] for w in windows] == [0x452b0a0, 0x3cc87b0], "allocation")


def ours(row):
    return row["id"].startswith(WINDOW_PREFIX)


if "--write" in sys.argv:
    register(HERE)
    reg = json.loads(index.read_bytes())
    c.require([w for w in reg["windows"] if ours(w)] == windows, "delta")
    reg["windows"] = [w for w in reg["windows"] if not ours(w)]
    body = json.loads(shard.read_bytes())
    body["windows"].extend(windows)
    for path, doc in [(shard, body), (index, reg)]:
        path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

reg = json.loads(index.read_bytes())
c.require(str(shard.relative_to(ROOT)) in reg["shards"], "shard")
c.require(not any(ours(w) for w in reg["windows"]), "root duplicate")
c.require([w for w in json.loads(shard.read_bytes())["windows"] if ours(w)] == windows, "window")
c.require(delta["evidence_sha256"].items() <= reg["evidence_sha256"].items(), "hashes")
print("0x452b0a0 and 0x3cc87b0 foundation registration and both evidence hashes verified")
