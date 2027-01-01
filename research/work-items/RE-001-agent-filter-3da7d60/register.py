"""Use the census registrar, moving the lookup to its dependency shard."""
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from register_census_delta import register


def main():
    index = ROOT / "research/byte-windows.json"
    shards = {
        0x4716520: ("research/byte-windows/dep-vendored-crates-06.json", "vendored-crates"),
    }
    original = index.read_text()
    before = json.loads(original)
    if not all(path in before["shards"] for path, _ in shards.values()):
        raise ValueError("missing shard")
    register(HERE)
    after = json.loads(index.read_text())
    added = after["windows"][-1:]
    del after["windows"][-1:]
    if before["windows"] != after["windows"] or [r["start"] for r in added] != list(shards):
        raise ValueError("unexpected change")
    for row in added:
        path, dependency = shards[row["start"]]
        if (row["component"], row.get("dependency")) != ("l1-shared", dependency):
            raise ValueError("unexpected owner")
        if row["evidence"] != str((HERE / "census.json").relative_to(ROOT)):
            raise ValueError("unexpected evidence")
        doc = json.loads((ROOT / path).read_text())
        if any(r.get("start") == row["start"] for r in doc["windows"]):
            raise ValueError(
                f"shard {path} already contains window {row['start']:#x}")
        doc["windows"].append(row)
        (ROOT / path).write_text(json.dumps(doc, separators=(",", ":")) + "\n")
    style = {"indent": 2} if original.startswith("{\n") else {"separators": (",", ":")}
    index.write_text(json.dumps(after, **style) + "\n")


if __name__ == "__main__":
    main()
