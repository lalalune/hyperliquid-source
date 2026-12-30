"""Run the repository census registrar on a scratch copy.

Keep the global inline list and unrelated shards in their original order.
Only this packet's two evidence hashes go into the index.
"""
import json
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import register_census_delta
from census import WINDOW_PREFIX


def register():
    index = Path("research/byte-windows.json")
    shard = Path("research/byte-windows/fp-consensus.json")
    original = json.loads((ROOT / index).read_bytes())
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        stage = Path(folder)
        packet = stage / HERE.relative_to(ROOT)
        packet.mkdir(parents=True)
        for file in ("census.py", "census.json", "bodies.bin"):
            shutil.copyfile(HERE / file, packet / file)
        (stage / shard.parent).mkdir()
        for file in [index, *original["shards"]]:
            shutil.copyfile(ROOT / file, stage / file)
        register_census_delta.ROOT = stage
        register_census_delta.register(packet)
        registered = json.loads((stage / index).read_bytes())
        additions = [w for w in registered["windows"] if w["id"].startswith(WINDOW_PREFIX)]
        if len(additions) != 2 or registered["windows"][:-2] != original["windows"]:
            raise ValueError("unexpected census delta")
        original["evidence_sha256"] = registered["evidence_sha256"]
        # This shard also carries dependency rows. Re-sharding it by
        # component would move those rows into other lanes. Apply the
        # same registrar directly to its inline window list instead.
        before = json.loads((ROOT / shard).read_bytes())
        subset = dict(before, evidence_sha256={})
        (stage / index).write_text(json.dumps(subset), encoding="utf-8")
        register_census_delta.register(packet)
        result = json.loads((stage / index).read_bytes())
        result.pop("evidence_sha256")
        kept = [w for w in before["windows"] if not w["id"].startswith(WINDOW_PREFIX)]
        if result["windows"] != kept + additions:
            raise ValueError("unexpected shard delta")
        (ROOT / shard).write_text(json.dumps(result, separators=(",", ":")) + "\n", encoding="utf-8")
        (ROOT / index).write_text(json.dumps(original, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    register()
