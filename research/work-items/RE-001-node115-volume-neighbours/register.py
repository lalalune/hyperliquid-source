"""Run the repository census registrar and move only this delta into its owner shards."""
import json
from pathlib import Path
import sys

from census import HERE, ROOT, WINDOW_PREFIX, build_delta, sha
from register_census_delta import register

INDEX = Path("research/byte-windows.json")
SHARDS = {k: Path(f"research/byte-windows/fp-{k}.json") for k in ("assets","orderbook","exchange")}
SHARDS["foundation"] = Path("research/byte-windows/dep-vendored-crates-06.json")


def write(path, data):
    path.write_text(json.dumps(data, separators=(",", ":")) + "\n")


if sys.argv[1:] == ["--register"]:
    register(ROOT / HERE)
    index = json.loads(INDEX.read_text())
    rows = [w for w in index["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    if not (len(rows) == 14):
        raise AssertionError()
    for component, path in SHARDS.items():
        if not (str(path) in index["shards"]):
            raise AssertionError()
        shard = json.loads(path.read_text())
        shard["windows"].extend(w for w in rows if w.get("component") == component)
        write(path, shard)
    index["windows"] = [w for w in index["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
    write(INDEX, index)

doc = (HERE / "census.json").read_bytes()
delta = build_delta(json.loads(doc)["records"], sha((HERE / "bodies.bin").read_bytes()), sha(doc))
index = json.loads(INDEX.read_text())
if not (delta["evidence_sha256"].items() <= index["evidence_sha256"].items()):
    raise AssertionError()
for component, path in SHARDS.items():
    expected = [{k: v for k, v in w.items() if v is not None} for w in delta["windows"] if w["component"] == component]
    actual = [w for w in json.loads(path.read_text())["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    if not (expected == actual):
        raise AssertionError()
    print(path, len(actual), sum(w["end"] - w["start"] for w in actual))
