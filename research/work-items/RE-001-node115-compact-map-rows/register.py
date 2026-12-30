"""Route the row projections via the census registrar."""
import json
import sys

from census import HERE, ROOT, WINDOW_PREFIX, build_delta, TARGETS, c

# Another packet registered these intervals first. They stay compared here but are not registered twice.
ELSEWHERE = {0x3d5ca30: 'node115-p01-address-in-place-collect-3d5ca30', 0x3d5d140: 'node115-p01-address-in-place-collect-3d5d140'}
index = ROOT / "research/byte-windows.json"
data = (HERE / "census.json").read_bytes()
delta = build_delta(json.loads(data)["records"], c.digest((HERE / "bodies.bin").read_bytes()), c.digest(data))
windows = delta["windows"]
c.require([w["start"] for w in windows] == list(TARGETS), "ranges")
c.require(all(w["component"] == "foundation" for w in windows)
          and [w.get("dependency") for w in windows] == ["rust-alloc"] * 3, "ownership")
destinations = {"dep-rust-alloc-02.json": windows}

destinations = {k: [w for w in v if w["start"] not in ELSEWHERE] for k, v in destinations.items()}
destinations = {k: v for k, v in destinations.items() if v}


def ours(row):
    return row["id"].startswith(WINDOW_PREFIX)


def save(path, doc):
    path.write_text(json.dumps(doc, separators=(",", ":")) + "\n", encoding="utf-8")


if "--write" in sys.argv:
    reg = json.loads(index.read_bytes())
    reg["evidence_sha256"].update(delta["evidence_sha256"])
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
print("Row projections and both evidence hashes verified")
