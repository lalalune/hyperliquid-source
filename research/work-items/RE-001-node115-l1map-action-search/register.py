"""Route the search through the census registrar to the rust-alloc shard."""
import json
import sys
from pathlib import Path

from census import HERE, ROOT, WINDOW_PREFIX, build_delta, c
from register_census_delta import register

index = ROOT / "research/byte-windows.json"
shard = ROOT / "research/byte-windows/dep-rust-alloc-02.json"
data = (HERE / "census.json").read_bytes()
delta = build_delta(json.loads(data)["records"], c.digest((HERE / "bodies.bin").read_bytes()), c.digest(data))
window, = delta["windows"]
c.require(window["dependency"] == "rust-alloc" and window["start"] == 0x4555d80, "allocation")


def ours(row):
    return row["id"].startswith(WINDOW_PREFIX)


if "--write" in sys.argv:
    register(HERE)
    reg = json.loads(index.read_bytes())
    c.require([w for w in reg["windows"] if ours(w)] == [window], "delta")
    reg["windows"].remove(window)
    body = json.loads(shard.read_bytes())
    body["windows"].append(window)
    for path, doc in [(shard, body), (index, reg)]:
        path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")

reg = json.loads(index.read_bytes())
c.require(str(shard.relative_to(ROOT)) in reg["shards"], "shard")
c.require(not any(ours(w) for w in reg["windows"]), "root duplicate")
c.require([w for w in json.loads(shard.read_bytes())["windows"] if ours(w)] == [window], "window")
c.require(delta["evidence_sha256"].items() <= reg["evidence_sha256"].items(), "hashes")
print("0x4555d80 rust-alloc registration and both evidence hashes verified")
