"""Run the census registrar, sharding just its delta into fp-l1-shared."""
import json
from pathlib import Path
import shutil
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register
from shard_byte_windows import shard_registry

INDEX = "research/byte-windows.json"
SHARD = "research/byte-windows/fp-l1-shared.json"


def main():
    index = ROOT / INDEX
    before = json.loads(index.read_text(encoding="utf-8"))
    register(HERE)
    after = json.loads(index.read_text(encoding="utf-8"))
    delta = after["windows"][-1:]
    del after["windows"][-1:]
    if any(w["component"] != "l1-shared" for w in delta) or after["windows"] != before["windows"]:
        raise ValueError("unexpected inline change")
    # Leave all pre-existing inline entries and unrelated shards where they are.
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        tmp = Path(folder)
        (tmp / SHARD).parent.mkdir(parents=True)
        shutil.copyfile(ROOT / SHARD, tmp / SHARD)
        (tmp / INDEX).write_text(json.dumps(dict(schema_version=1, shards=[SHARD], windows=delta)), encoding="utf-8")
        result = shard_registry(tmp)
        if result["shards"] != [SHARD]:
            raise ValueError("unexpected shard split")
        shutil.copyfile(tmp / SHARD, ROOT / SHARD)
    index.write_text(json.dumps(after, separators=(",", ":"), ensure_ascii=False)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
