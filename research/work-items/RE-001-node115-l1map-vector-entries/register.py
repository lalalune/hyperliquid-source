"""Route two L1Map entries and two rust-alloc helpers via the census registrar."""
import json
import sys

from census import HERE, ROOT, WINDOW_PREFIX, build_delta, c
from register_census_delta import register

index = ROOT / "research/byte-windows.json"
data = (HERE / "census.json").read_bytes()
delta = build_delta(json.loads(data)["records"], c.digest((HERE / "bodies.bin").read_bytes()), c.digest(data))
windows = delta["windows"]
c.require([w["start"] for w in windows] == [0x3ccfa20, 0x3cd5c20, 0x3dbe210, 0x3dc6170], "ranges")
c.require(all(w["component"] == "foundation" for w in windows)
          and [w.get("dependency") for w in windows] == [None, None, "rust-alloc", "rust-alloc"], "ownership")
destinations = {"fp-foundation.json": windows[:2], "dep-rust-alloc-02.json": windows[2:]}


def ours(row):
    return row["id"].startswith(WINDOW_PREFIX)


def save(path, doc):
    path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")


if "--write" in sys.argv:
    register(HERE)
    reg = json.loads(index.read_bytes())
    c.require([w for w in reg["windows"] if ours(w)] == windows, "delta")
    reg["windows"] = [w for w in reg["windows"] if not ours(w)]
    for name, expected in destinations.items():
        path = index.with_suffix("") / name
        body = json.loads(path.read_bytes())
        body["windows"].extend(expected)
        save(path, body)
    save(index, reg)

reg = json.loads(index.read_bytes())
c.require(not any(ours(w) for w in reg["windows"]), "root duplicate")
for name, expected in destinations.items():
    path = index.with_suffix("") / name
    c.require(str(path.relative_to(ROOT)) in reg["shards"], "shard")
    c.require([w for w in json.loads(path.read_bytes())["windows"] if ours(w)] == expected, "registration")
c.require(delta["evidence_sha256"].items() <= reg["evidence_sha256"].items(), "hashes")
print("Two foundation entries, two rust-alloc collectors and both evidence hashes verified")
