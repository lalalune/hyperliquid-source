"""The registered node #115 Storage code allocation, independent of dependency tags."""
import csv
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
WI = ROOT / "research/work-items"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry, require  # noqa: E402

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COLUMNS = ["start", "end", "allocation", "window", "target_sha256", "evidence"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(registry=None):
    windows = [r for r in (registry or load_registry(ROOT))["windows"] if r["target"] == "node115" and r["component"] == "storage"]
    lines = ["\t".join(COLUMNS)]
    for w in sorted(windows, key=lambda r: r["start"]):
        lines.append("\t".join([hex(w["start"]), hex(w["end"]), w.get("dependency", "first-party"),
                                w["id"], w["target_body_sha256"], w["evidence"]]))
    return "\n".join(lines) + "\n"


def scope():
    with (HERE / "scope.tsv").open() as handle:
        rows = list(csv.DictReader(handle, delimiter="\t"))
    table = {int(r["start"], 16): r for r in rows}
    require(len(table) == len(rows) and list(table) == sorted(table), "duplicate or unsorted start")
    require(all(int(r["end"], 16) > a for a, r in table.items()), "scope size")
    return table


if __name__ == "__main__":
    print(snapshot(), end="")
