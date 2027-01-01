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
    if len(sys.argv) != 1:
        print("usage: register.py", file=sys.stderr)
        raise SystemExit(2)
    index = ROOT / INDEX
    before = json.loads(index.read_text())
    register(HERE)
    after = json.loads(index.read_text())
    delta = after["windows"][-1:]
    del after["windows"][-1:]
    if any(w["component"] != "l1-shared" for w in delta) or after["windows"] != before["windows"]:
        raise ValueError("unexpected inline change")
    # Leave all pre-existing inline entries and unrelated shards where they are.
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        tmp = Path(folder)
        (tmp / SHARD).parent.mkdir(parents=True)
        shutil.copyfile(ROOT / SHARD, tmp / SHARD)
        (tmp / INDEX).write_text(json.dumps(dict(schema_version=1, shards=[SHARD], windows=delta)))
        result = shard_registry(tmp)
        if result["shards"] != [SHARD]:
            raise ValueError("unexpected shard split")
        shutil.copyfile(tmp / SHARD, ROOT / SHARD)
    index.write_text(json.dumps(after, separators=(",", ":"), ensure_ascii=False)+"\n")


if __name__ == "__main__":
    main()
