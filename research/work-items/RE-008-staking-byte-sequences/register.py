"""Apply the repository census registrar, sharding just this staking delta."""
import json
from pathlib import Path
import sys
import tempfile

from census import HERE, ROOT, WINDOW_PREFIX

sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register
from shard_byte_windows import shard_registry

if __name__ == "__main__":
    register(HERE)
    index = ROOT / "research/byte-windows.json"
    doc = json.loads(index.read_bytes())
    shard = "research/byte-windows/fp-staking.json"
    assert shard in doc["shards"]
    delta = [w for w in doc["windows"] if w["id"].startswith(WINDOW_PREFIX)]
    assert delta and all(w["component"] == "staking" for w in delta)
    # Leave other packets' inline windows and shard order alone.
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        scratch = Path(tmp)
        (scratch/shard).parent.mkdir(parents=True)
        existing = json.loads((ROOT/shard).read_bytes())
        (scratch/index.relative_to(ROOT)).write_text(json.dumps(
            dict(schema_version=1, windows=delta, shards=[])), encoding="utf-8")
        assert shard_registry(scratch)["shards"] == [shard]
        # Existing rows can have other component allocations. Leave them in place.
        existing["windows"].extend(json.loads((scratch/shard).read_bytes())["windows"])
        (ROOT/shard).write_text(json.dumps(existing, separators=(",", ":")) + "\n", encoding="utf-8")
    doc["windows"] = [w for w in doc["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
    index.write_text(json.dumps(doc, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
