"""Use the existing registrar and preserve the staking and collect_seq shard split."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX, HVS, RETIRED

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register


def main():
    index = ROOT / "research/byte-windows.json"
    folder = ROOT / "research/byte-windows"
    paths = {HVS: folder / "dep-json-collect-seq.json", RETIRED: folder / "fp-staking.json"}
    pretty = {a: p.read_bytes().startswith(b"{\n") for a, p in paths.items()}
    register(HERE)
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert len(rows) == 2 and {w["start"] for w in rows} == paths.keys()
    for w in rows:
        a = w["start"]
        assert (w.get("dependency") == "vendored-crates") == (a == HVS)
        file = paths[a]
        assert file.relative_to(ROOT).as_posix() in doc["shards"]
        shard = json.loads(file.read_bytes())
        shard["windows"].append(w)
        options = dict(indent=2) if pretty[a] else dict(separators=(",", ":"))
        file.write_text(json.dumps(shard, **options) + "\n", encoding="utf-8")
    doc["windows"] = [w for w in doc["windows"] if w not in rows]
    index.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
