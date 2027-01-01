"""RE-006 #3915: owner of every slot target of the vtables in data.tsv, from the byte-window registry.

Default mode checks that slots.tsv lists exactly the slots of data.tsv; the owner
column is a registry snapshot, and changes since then are counted on stderr only.
--write regenerates slots.tsv from the current registry.
"""
import argparse
import collections
import csv
import hashlib
import io
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

COLUMNS = ["vtable", "slot", "target", "owner"]


def registry():
    owners = {}
    # Six Debug methods live in the root document, outside the shard directory.
    for w in byte_progress.load_registry(ROOT)["windows"]:
        if w.get("target") == "node115" and w.get("comparison_mode") != "extent-mismatch":
            owners[int(w["start"])] = ("library:" if w.get("dependency") else "") + w["component"]
    return owners


def slots():
    with (HERE / "data.tsv").open() as stream:
        for row in csv.DictReader(stream, delimiter="\t", strict=True):
            if row["kind"] != "vtable":
                continue
            if row["drop"] not in ("0", "-"):
                yield row["address"], "drop", row["drop"]
            for i, method in enumerate(row["methods"].split(",")):
                yield row["address"], str(i), method


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    owners = registry()
    live = [[v, s, t, owners.get(int(t, 16), "open")] for v, s, t in slots()]
    path = HERE / "slots.tsv"
    if args.write:
        path.write_text("\n".join("\t".join(r) for r in [COLUMNS, *live]) + "\n")
    table = list(csv.reader(io.StringIO(path.read_text()), delimiter="\t", strict=True))[1:]
    if [r[:3] for r in table] != [r[:3] for r in live]:
        raise ValueError("slots.tsv does not list the vtable slots of data.tsv")
    vtables = collections.defaultdict(list)
    for v, s, t, o in table:
        vtables[v].append(o)
    targets = {}
    for v, s, t, o in table:
        targets[t] = o
    print("vtables", len(vtables), "slots", len(table), "distinct targets", len(targets))
    print("snapshot: vtables with every slot registered", sum(all(o != "open" for o in os) for os in vtables.values()))
    print("snapshot: distinct targets by owner", dict(sorted(collections.Counter(targets.values()).items())))
    print("slots.tsv", hashlib.sha256(path.read_bytes()).hexdigest())
    moved = sum(r[3] != l[3] for r, l in zip(table, live))
    print(f"registry moved since the snapshot: {moved} slot owners differ", file=sys.stderr)


if __name__ == "__main__":
    main()
