"""Route the checked census delta to the two existing owner shards."""
import json
import sys

from census import HERE, ROOT, WINDOW_PREFIX, OUTER, USER

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register


def main():
    index = ROOT / "research/byte-windows.json"
    directory = ROOT / "research/byte-windows"
    shards = {USER: directory / "fp-staking.json",
              OUTER: directory / "dep-json-collect-seq.json"}
    originals = {a: p.read_bytes() for a, p in shards.items()}
    register(HERE)
    doc = json.loads(index.read_bytes())
    delta = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert len(delta) == 2 and {w["start"] for w in delta} == set(shards)
    for w in delta:
        a = w["start"]
        assert (w.get("dependency") == "vendored-crates") == (a == OUTER)
        path = shards[a]
        assert path.relative_to(ROOT).as_posix() in doc["shards"]
        shard = json.loads(path.read_bytes())
        shard["windows"].append(w)
        if originals[a].startswith(b"{\n"):
            payload = json.dumps(shard, indent=2)
        else:
            payload = json.dumps(shard, separators=(",", ":"))
        path.write_text(payload + "\n", encoding="utf-8")
    doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
    index.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
